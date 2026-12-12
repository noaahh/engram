// Package gitsync synchronises a git-backed vault: it pulls before writes and
// on an interval, commits what the tools wrote, pushes, and resolves
// conflicts without losing text.
//
// Guarantees:
//   - Never discards a write: local changes are committed before pushing.
//   - Never leaves the working tree half-merged: merge conflicts are either
//     resolved into a clean merge commit with a conflict copy preserving local
//     content byte for byte, or aborted cleanly if resolution cannot proceed.
//   - Never aborts a merge it did not start: a merge a person has in progress
//     pauses syncing instead, and a merge engram left behind is recognised by
//     a marker in the git directory.
//   - Commits only the files it wrote, never other staged changes.
//   - Surfaces sync errors and conflict copies via tool warnings and memory_doctor.
package gitsync

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/noaahh/engram/internal/config"
	"github.com/noaahh/engram/internal/fsutil"
	"github.com/noaahh/engram/internal/textutil"
	"github.com/noaahh/engram/internal/vaultsync"
)

// MergeMarker is the file engram writes inside the git directory while it
// runs a merge, so a leftover MERGE_HEAD can be told apart from a merge a
// person started.
const MergeMarker = "ENGRAM_MERGE"

const gitTimeout = 30 * time.Second

// Exec runs a command and returns its output. Tests replace it.
type Exec func(ctx context.Context, argv []string, env []string) (stdout, stderr []byte, err error)

func defaultExec(ctx context.Context, argv []string, env []string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = env
	cmd.WaitDelay = time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	return stdout.Bytes(), stderr.Bytes(), err
}

type result struct {
	code   int
	stdout string
	stderr string
}

func (r result) ok() bool { return r.code == 0 }

func (r result) errLine() string {
	return textutil.LastLine("unknown git error", r.stderr, r.stdout)
}

// nulList splits NUL-terminated `git -z` output; paths come back unquoted.
func nulList(out string) []string {
	var items []string
	for _, item := range strings.Split(out, "\x00") {
		if item != "" {
			items = append(items, item)
		}
	}
	return items
}

func utcStamp() string { return time.Now().UTC().Format("2006-01-02 15:04") + " UTC" }

// Git is the git implementation of vaultsync.Syncer.
type Git struct {
	cfg       *config.Config
	vault     string
	vaultLock *sync.Mutex
	onChanged func()

	// Exec runs git; tests replace it to simulate failures.
	Exec Exec

	stateMu       sync.Mutex
	lastPullAt    string
	lastPullError string
	lastPushAt    string
	lastPushError string
	conflicts     []vaultsync.ConflictRecord

	loop Loop
}

// New returns the Syncer for cfg: git sync when it is enabled, a no-op otherwise.
// onPullChanged runs, with the vault lock held, after a pull brought in changes.
func New(cfg *config.Config, vaultLock *sync.Mutex, onPullChanged func()) vaultsync.Syncer {
	if !cfg.GitSync {
		return vaultsync.Disabled{}
	}
	return NewGit(cfg, vaultLock, onPullChanged)
}

// NewGit returns a git syncer regardless of the setting.
func NewGit(cfg *config.Config, vaultLock *sync.Mutex, onPullChanged func()) *Git {
	return &Git{cfg: cfg, vault: cfg.Vault, vaultLock: vaultLock, onChanged: onPullChanged, Exec: defaultExec}
}

// Enabled reports whether git sync is switched on.
func (g *Git) Enabled() bool { return g.cfg.GitSync }

// env is the environment of every git command. GIT_LITERAL_PATHSPECS makes
// git take each path engram passes as a file name, so a note named "*.md" or
// ":(glob)x.md" stages that note only and never sweeps in other files. git
// refuses it next to any other global pathspec setting, so those are dropped.
func (g *Git) env() []string {
	env := []string{"GIT_TERMINAL_PROMPT=0", "GIT_LITERAL_PATHSPECS=1"}
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		switch name {
		case "GIT_TERMINAL_PROMPT", "GIT_LITERAL_PATHSPECS", "GIT_GLOB_PATHSPECS", "GIT_NOGLOB_PATHSPECS", "GIT_ICASE_PATHSPECS":
			continue
		}
		env = append(env, kv)
	}
	return env
}

func (g *Git) git(args ...string) result { return g.gitOpts(false, args...) }

func (g *Git) gitOpts(withIdentity bool, args ...string) result {
	argv := []string{"git", "-C", g.vault}
	if withIdentity {
		name, email := g.identity()
		argv = append(argv, "-c", "user.name="+name, "-c", "user.email="+email)
	}
	argv = append(argv, args...)
	ctx, cancel := context.WithTimeout(context.Background(), gitTimeout)
	defer cancel()
	stdout, stderr, err := g.Exec(ctx, argv, g.env())
	switch {
	case err == nil:
		return result{stdout: string(stdout), stderr: string(stderr)}
	case errors.Is(err, context.DeadlineExceeded):
		return result{code: 124, stderr: fmt.Sprintf("git %s timed out after %ss", args[0], textutil.G6(gitTimeout.Seconds()))}
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return result{code: exitErr.ExitCode(), stdout: string(stdout), stderr: string(stderr)}
	}
	return result{code: 127, stderr: fmt.Sprintf("git could not be run: %v", err)}
}

func (g *Git) gitBytes(args ...string) ([]byte, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), gitTimeout)
	defer cancel()
	stdout, _, err := g.Exec(ctx, append([]string{"git", "-C", g.vault}, args...), g.env())
	return stdout, err == nil
}

func (g *Git) identity() (string, string) {
	name, email := g.cfg.GitAuthorName, g.cfg.GitAuthorEmail
	if name == "" {
		if r := g.git("config", "--get", "user.name"); r.ok() {
			name = strings.TrimSpace(r.stdout)
		}
	}
	if email == "" {
		if r := g.git("config", "--get", "user.email"); r.ok() {
			email = strings.TrimSpace(r.stdout)
		}
	}
	if name == "" {
		name = "engram"
	}
	if email == "" {
		email = "engram@localhost"
	}
	return name, email
}

func (g *Git) isRepo() bool {
	r := g.git("rev-parse", "--is-inside-work-tree")
	return r.ok() && strings.TrimSpace(r.stdout) == "true"
}

func (g *Git) branch() string {
	if g.cfg.GitBranch != "" {
		return g.cfg.GitBranch
	}
	r := g.git("rev-parse", "--abbrev-ref", "HEAD")
	if !r.ok() {
		return ""
	}
	name := strings.TrimSpace(r.stdout)
	if name == "" || name == "HEAD" {
		// Unborn repo (before the first commit): read the symbolic ref instead.
		if sym := g.git("symbolic-ref", "--short", "HEAD"); sym.ok() {
			return strings.TrimSpace(sym.stdout)
		}
		return ""
	}
	return name
}

func (g *Git) hasMergeHead() bool { return g.git("rev-parse", "-q", "--verify", "MERGE_HEAD").ok() }

func (g *Git) abortMergeIfNeeded() {
	if g.hasMergeHead() {
		g.git("merge", "--abort")
	}
}

func (g *Git) mergeMarker() string {
	r := g.git("rev-parse", "--absolute-git-dir")
	dir := strings.TrimSpace(r.stdout)
	if !r.ok() || dir == "" {
		return ""
	}
	return filepath.Join(dir, MergeMarker)
}

func (g *Git) dirtyTracked() []string {
	entries := nulList(g.git("status", "--porcelain", "-z", "--untracked-files=no").stdout)
	var paths []string
	for i := 0; i < len(entries); i++ {
		entry := entries[i]
		if len(entry) > 3 {
			paths = append(paths, entry[3:])
		}
		if strings.HasPrefix(entry, "R") || strings.HasPrefix(entry, "C") {
			i++ // a rename or copy is followed by its source path
		}
	}
	return paths
}

func (g *Git) writeConflictCopy(relPath string, data []byte) (string, error) {
	return WriteConflictCopy(g.vault, relPath, data)
}

// WriteConflictCopy writes data to a new file next to relPath, named
// <stem>.conflict-<YYYYMMDD-HHMMSS><suffix>, and returns its vault-relative
// path. The file is created exclusively and never through a symlink: the
// merge has just checked out the remote's files, and a remote that plants a
// symlink at the next conflict copy's name must not get the local version
// written wherever that link points.
func WriteConflictCopy(vault, relPath string, data []byte) (string, error) {
	stamp := time.Now().UTC().Format("20060102-150405")
	dir, name := path.Split(relPath)
	suffix := fsutil.Suffix(name)
	stem := strings.TrimSuffix(name, suffix)
	// Keep the name within 255 bytes, cutting the stem on a rune boundary.
	for len(stem)+len(".conflict-")+len(stamp)+4+len(suffix) > 255 && stem != "" {
		_, size := utf8.DecodeLastRuneInString(stem)
		stem = stem[:len(stem)-size]
	}
	parent := filepath.Join(vault, dir)
	if err := os.MkdirAll(parent, 0o777); err != nil {
		return "", err
	}
	if real := fsutil.Resolve(parent); !fsutil.IsRelativeTo(real, fsutil.Resolve(vault)) {
		return "", fmt.Errorf("conflict copy for %s would be written outside the vault", relPath)
	}
	for counter := 0; counter < 1000; counter++ {
		tag := stamp
		if counter > 0 {
			tag = fmt.Sprintf("%s-%d", stamp, counter)
		}
		candidate := dir + stem + ".conflict-" + tag + suffix
		f, err := os.OpenFile(filepath.Join(vault, candidate), os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o666)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		_, err = f.Write(data)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(filepath.Join(vault, candidate))
			return "", err
		}
		return candidate, nil
	}
	return "", fmt.Errorf("could not allocate a unique conflict filename for %s", relPath)
}

// resolveMergeConflicts resolves an in-progress conflicted merge without
// losing either side's content.
func (g *Git) resolveMergeConflicts(branch string) ([]vaultsync.ConflictRecord, []string, error) {
	conflicted := nulList(g.git("diff", "--name-only", "-z", "--diff-filter=U").stdout)
	if len(conflicted) == 0 {
		return nil, nil, errors.New("merge failed with no unmerged paths")
	}
	var records []vaultsync.ConflictRecord
	var warnings []string
	now := utcStamp()
	for _, rel := range conflicted {
		ours, oursOK := g.gitBytes("show", ":2:"+rel)
		_, theirsOK := g.gitBytes("show", ":3:"+rel)
		switch {
		case oursOK && theirsOK:
			// Both sides modified the file: keep the remote at the canonical path and
			// preserve the local version verbatim as a sibling conflict copy.
			if co := g.git("checkout", "--theirs", "--", rel); !co.ok() {
				return nil, nil, fmt.Errorf("git checkout --theirs failed for %s: %s", rel, co.errLine())
			}
			copyRel, err := g.writeConflictCopy(rel, ours)
			if err != nil {
				return nil, nil, err
			}
			if add := g.git("add", "--", rel, copyRel); !add.ok() {
				return nil, nil, fmt.Errorf("git add failed during conflict resolution: %s", add.errLine())
			}
			records = append(records, vaultsync.ConflictRecord{Path: rel, ConflictCopy: copyRel, At: now})
			warnings = append(warnings, fmt.Sprintf("git sync conflict on %s; kept remote version "+
				"and preserved local copy as %s", rel, copyRel))
		case oursOK:
			// Modify/delete conflict: keep the local file so no write is lost.
			if co := g.git("checkout", "--ours", "--", rel); !co.ok() {
				return nil, nil, fmt.Errorf("git checkout --ours failed for %s: %s", rel, co.errLine())
			}
			if add := g.git("add", "--", rel); !add.ok() {
				return nil, nil, fmt.Errorf("git add failed for %s: %s", rel, add.errLine())
			}
			warnings = append(warnings, fmt.Sprintf("git sync conflict on %s (deleted remotely); kept local version", rel))
		case theirsOK:
			// Delete/modify conflict: keep the remote file so remote edits are preserved.
			if co := g.git("checkout", "--theirs", "--", rel); !co.ok() {
				return nil, nil, fmt.Errorf("git checkout --theirs failed for %s: %s", rel, co.errLine())
			}
			if add := g.git("add", "--", rel); !add.ok() {
				return nil, nil, fmt.Errorf("git add failed for %s: %s", rel, add.errLine())
			}
			warnings = append(warnings, fmt.Sprintf("git sync conflict on %s (deleted locally); kept remote version", rel))
		default:
			return nil, nil, fmt.Errorf("could not read conflict stages for %s", rel)
		}
	}
	msg := fmt.Sprintf("engram: resolve merge conflict on %s (preserved local copies)", branch)
	if commit := g.gitOpts(true, "commit", "-m", msg); !commit.ok() {
		return nil, nil, fmt.Errorf("git commit failed after resolving conflicts: %s", commit.errLine())
	}
	return records, warnings, nil
}

func (g *Git) setPullOK() {
	g.stateMu.Lock()
	g.lastPullAt = utcStamp()
	g.lastPullError = ""
	g.stateMu.Unlock()
}

func (g *Git) setPullError(msg string) {
	g.stateMu.Lock()
	g.lastPullError = msg
	g.stateMu.Unlock()
}

func (g *Git) setPushOK() {
	g.stateMu.Lock()
	g.lastPushAt = utcStamp()
	g.lastPushError = ""
	g.stateMu.Unlock()
}

func (g *Git) setPushError(msg string) {
	g.stateMu.Lock()
	g.lastPushError = msg
	g.stateMu.Unlock()
}

// Pull takes the vault lock and pulls.
func (g *Git) Pull(reason string) vaultsync.Result {
	if !g.Enabled() {
		return vaultsync.Result{}
	}
	g.vaultLock.Lock()
	defer g.vaultLock.Unlock()
	return g.PullLocked(reason)
}

// PullLocked fetches and merges the remote branch without leaving broken
// state. The caller holds the vault lock.
func (g *Git) PullLocked(reason string) vaultsync.Result {
	var res vaultsync.Result
	if !g.Enabled() {
		return res
	}
	if !g.isRepo() {
		msg := fmt.Sprintf("git sync enabled, but %s is not a git repository", g.vault)
		g.setPullError(msg)
		res.Warnings = append(res.Warnings, msg)
		return res
	}
	branch := g.branch()
	if branch == "" {
		msg := "git sync could not determine current branch (detached HEAD?)"
		g.setPullError(msg)
		res.Warnings = append(res.Warnings, msg)
		return res
	}
	marker := g.mergeMarker()
	if g.hasMergeHead() {
		if marker == "" || !fsutil.Exists(marker) {
			// A person is in the middle of a merge: aborting it would throw away
			// their resolution work, so leave it alone and pause syncing.
			msg := "a git merge that engram did not start is in progress in the vault; " +
				"git sync is paused until it is committed or aborted"
			g.setPullError(msg)
			res.Warnings = append(res.Warnings, msg)
			return res
		}
		g.abortMergeIfNeeded()
		res.Warnings = append(res.Warnings, "aborted an interrupted engram merge before syncing")
	}
	if marker != "" {
		os.Remove(marker)
	}

	remote := g.cfg.GitRemote
	if !g.git("remote", "get-url", remote).ok() {
		msg := fmt.Sprintf("git remote %s is not configured", textutil.Repr(remote))
		g.setPullError(msg)
		res.Warnings = append(res.Warnings, msg)
		return res
	}
	if fetch := g.git("fetch", remote, branch); !fetch.ok() {
		errLine := fetch.errLine()
		// An empty remote with no commits yet is not fatal.
		if strings.Contains(strings.ToLower(errLine), "couldn't find remote ref") {
			g.setPullOK()
			return res
		}
		msg := fmt.Sprintf("git fetch failed (%s): %s", reason, errLine)
		g.setPullError(msg)
		res.Warnings = append(res.Warnings, msg)
		return res
	}
	remoteRef := "refs/remotes/" + remote + "/" + branch
	rs := g.git("rev-parse", "-q", "--verify", remoteRef)
	if !rs.ok() {
		g.setPullOK()
		return res
	}
	remoteSHA := strings.TrimSpace(rs.stdout)
	head := g.git("rev-parse", "-q", "--verify", "HEAD")
	localSHA := ""
	if head.ok() {
		localSHA = strings.TrimSpace(head.stdout)
	}
	if localSHA == remoteSHA {
		g.setPullOK()
		return res
	}
	if localSHA != "" && g.git("merge-base", "--is-ancestor", remoteSHA, localSHA).ok() {
		// Local is ahead of the remote; nothing new to merge.
		g.setPullOK()
		return res
	}
	if marker != "" {
		os.WriteFile(marker, []byte(remoteSHA+"\n"), 0o666)
	}
	merged := g.mergeRemote(&res, branch, remoteRef)
	if marker != "" {
		os.Remove(marker)
	}
	if !merged {
		return res
	}
	if res.Changed && g.onChanged != nil {
		g.onChanged()
	}
	return res
}

// mergeRemote merges the fetched branch; false means the pull stops with a warning.
func (g *Git) mergeRemote(res *vaultsync.Result, branch, remoteRef string) bool {
	// 1. Try a fast-forward first.
	if g.git("merge", "--ff-only", remoteRef).ok() {
		res.Changed = true
		g.setPullOK()
		return true
	}
	// 2. Diverged histories: try a clean merge; if it conflicts, keep both sides.
	merge := g.gitOpts(true, "merge", "--no-edit", remoteRef)
	if merge.ok() {
		res.Changed = true
		g.setPullOK()
		return true
	}
	if len(nulList(g.git("diff", "--name-only", "-z", "--diff-filter=U").stdout)) > 0 {
		records, warnings, err := g.resolveMergeConflicts(branch)
		if err != nil {
			g.abortMergeIfNeeded()
			msg := fmt.Sprintf("git merge conflict could not be auto-resolved (aborted cleanly): %v", err)
			g.setPullError(msg)
			res.Warnings = append(res.Warnings, msg)
			return false
		}
		res.Changed = true
		res.Conflicts = append(res.Conflicts, records...)
		res.Warnings = append(res.Warnings, warnings...)
		g.stateMu.Lock()
		g.conflicts = append(g.conflicts, records...)
		if len(g.conflicts) > 20 {
			g.conflicts = g.conflicts[len(g.conflicts)-20:]
		}
		g.lastPullAt = utcStamp()
		g.lastPullError = ""
		g.stateMu.Unlock()
		return true
	}
	// Failed without unmerged entries (for example a dirty working tree).
	g.abortMergeIfNeeded()
	msg := "git merge failed (working tree left intact): " + merge.errLine()
	if dirty := g.dirtyTracked(); len(dirty) > 0 {
		if len(dirty) > 5 {
			dirty = dirty[:5]
		}
		msg += "; uncommitted changes to " + strings.Join(dirty, ", ") + " block the merge, commit or discard them"
	}
	g.setPullError(msg)
	res.Warnings = append(res.Warnings, msg)
	return false
}

// CommitAndPush takes the vault lock and commits and pushes paths.
func (g *Git) CommitAndPush(paths []string, message string) vaultsync.Result {
	g.vaultLock.Lock()
	defer g.vaultLock.Unlock()
	return g.CommitAndPushLocked(paths, message)
}

// CommitAndPushLocked stages and commits the given vault files, then pushes,
// reconciling once if the push is rejected. The caller holds the vault lock.
func (g *Git) CommitAndPushLocked(paths []string, message string) vaultsync.Result {
	var res vaultsync.Result
	if !g.Enabled() {
		return res
	}
	if !g.isRepo() {
		msg := fmt.Sprintf("git sync enabled, but %s is not a git repository", g.vault)
		g.setPushError(msg)
		res.Warnings = append(res.Warnings, msg)
		return res
	}
	branch := g.branch()
	if branch == "" {
		msg := "git sync could not determine current branch"
		g.setPushError(msg)
		res.Warnings = append(res.Warnings, msg)
		return res
	}
	if g.hasMergeHead() {
		msg := "write saved but not committed: a git merge that engram did not start is in " +
			"progress in the vault"
		g.setPushError(msg)
		res.Warnings = append(res.Warnings, msg)
		return res
	}
	rels := make([]string, len(paths))
	for i, p := range paths {
		rels[i] = filepath.ToSlash(fsutil.Rel(g.vault, p))
	}
	if add := g.git(append([]string{"add", "--"}, rels...)...); !add.ok() {
		msg := "git add failed: " + add.errLine()
		g.setPushError(msg)
		res.Warnings = append(res.Warnings, msg)
		return res
	}
	// Limit both the check and the commit to the written paths, so changes a
	// person staged by hand are not swept into an engram commit.
	if !g.git(append([]string{"diff", "--cached", "--quiet", "--"}, rels...)...).ok() {
		commit := g.gitOpts(true, append([]string{"commit", "-m", message, "--"}, rels...)...)
		if !commit.ok() {
			msg := "git commit failed: " + commit.errLine()
			g.setPushError(msg)
			res.Warnings = append(res.Warnings, msg)
			return res
		}
		res.Committed = true
	}
	remote := g.cfg.GitRemote
	push := g.git("push", remote, branch)
	if push.ok() {
		res.Pushed = true
		g.setPushOK()
		return res
	}
	// Push rejected: pull to merge (keeping any conflicts), then retry once.
	firstErr := push.errLine()
	reconcile := g.PullLocked("push-retry")
	res.Changed = res.Changed || reconcile.Changed
	res.Conflicts = append(res.Conflicts, reconcile.Conflicts...)
	res.Warnings = append(res.Warnings, reconcile.Warnings...)
	finalErr := firstErr
	if reconcile.Changed {
		retry := g.git("push", remote, branch)
		if retry.ok() {
			res.Pushed = true
			g.setPushOK()
			return res
		}
		finalErr = retry.errLine()
	}
	msg := "write committed locally, but git push failed: " + finalErr
	g.setPushError(msg)
	res.Warnings = append(res.Warnings, msg)
	return res
}

// PushPending pushes commits the remote does not have yet.
//
// A merge made by a background pull, or a write whose push failed, would
// otherwise stay local until the next write.
func (g *Git) PushPending() (bool, string) {
	if !g.Enabled() {
		return false, ""
	}
	g.vaultLock.Lock()
	defer g.vaultLock.Unlock()
	branch := g.branch()
	if branch == "" || !g.isRepo() {
		return false, ""
	}
	remote := g.cfg.GitRemote
	ahead := g.git("rev-list", "--count", "refs/remotes/"+remote+"/"+branch+"..HEAD")
	n, err := strconv.Atoi(strings.TrimSpace(ahead.stdout))
	if !ahead.ok() || err != nil || n <= 0 {
		return false, ""
	}
	push := g.git("push", remote, branch)
	if push.ok() {
		g.setPushOK()
		return true, ""
	}
	errLine := push.errLine()
	g.setPushError("pending local commits could not be pushed: " + errLine)
	return false, errLine
}

// Start begins periodic background pulling when an interval is set.
func (g *Git) Start() {
	if !g.Enabled() || g.cfg.GitPullInterval <= 0 {
		return
	}
	g.loop.Start(time.Duration(g.cfg.GitPullInterval*float64(time.Second)), func() {
		defer func() {
			if r := recover(); r != nil {
				g.setPullError(fmt.Sprintf("periodic pull failed: %v", r))
			}
		}()
		g.Pull("periodic")
		g.PushPending()
	})
}

// Stop ends periodic pulling, waiting up to two seconds for a sync in progress.
func (g *Git) Stop() { g.loop.Stop() }

// Loop runs a function in the background at an interval until Stop.
type Loop struct {
	mu   sync.Mutex
	stop chan struct{}
	done chan struct{}
}

// Start runs f every interval, the first time one interval from now. It
// does nothing when the loop already runs.
func (l *Loop) Start(interval time.Duration, f func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stop != nil {
		return
	}
	l.stop, l.done = make(chan struct{}), make(chan struct{})
	go func(stop, done chan struct{}) {
		defer close(done)
		timer := time.NewTimer(interval)
		defer timer.Stop()
		for {
			select {
			case <-stop:
				return
			case <-timer.C:
			}
			f()
			timer.Reset(interval)
		}
	}(l.stop, l.done)
}

// Stop ends the loop, waiting up to two seconds for a run in progress.
func (l *Loop) Stop() {
	l.mu.Lock()
	stop, done := l.stop, l.done
	l.stop, l.done = nil, nil
	l.mu.Unlock()
	if stop == nil {
		return
	}
	close(stop)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}

// DoctorLines reports sync health; with fix it pulls and pushes pending commits first.
func (g *Git) DoctorLines(fix bool) []string {
	if !g.Enabled() {
		return []string{"git sync: disabled"}
	}
	var lines []string
	if fix {
		res := g.Pull("doctor")
		if res.Changed {
			lines = append(lines, "git sync: pulled remote changes")
		}
		for _, w := range res.Warnings {
			lines = append(lines, "WARNING: "+w)
		}
		pushed, pushErr := g.PushPending()
		if pushed {
			lines = append(lines, "git sync: pushed pending local commits")
		} else if pushErr != "" {
			lines = append(lines, "WARNING: git push failed: "+pushErr)
		}
	}

	var branch, headSHA, aheadBehind string
	var dirty, mergeInProgress bool
	remote := g.cfg.GitRemote
	isRepo := func() bool {
		g.vaultLock.Lock()
		defer g.vaultLock.Unlock()
		if !g.isRepo() {
			return false
		}
		branch = g.branch()
		if branch == "" {
			branch = "detached"
		}
		head := g.git("rev-parse", "--short", "HEAD")
		headSHA = "unborn"
		if head.ok() {
			headSHA = strings.TrimSpace(head.stdout)
		}
		dirty = strings.TrimSpace(g.git("status", "--porcelain").stdout) != ""
		mergeInProgress = g.hasMergeHead()
		counts := g.git("rev-list", "--left-right", "--count", "HEAD...refs/remotes/"+remote+"/"+branch)
		if f := strings.Fields(counts.stdout); counts.ok() && len(f) == 2 {
			aheadBehind = fmt.Sprintf(", ahead %s, behind %s", f[0], f[1])
		}
		return true
	}()
	if !isRepo {
		return append(lines, fmt.Sprintf("git sync: WARNING: %s is not a git repository", g.vault))
	}

	tree := "clean"
	if mergeInProgress {
		tree = "MERGE IN PROGRESS (WARNING)"
	} else if dirty {
		tree = "dirty"
	}
	lines = append(lines, fmt.Sprintf("git sync: enabled, remote=%s, branch=%s (%s), tree=%s%s, pull_interval=%ss",
		remote, branch, headSHA, tree, aheadBehind, textutil.G6(g.cfg.GitPullInterval)))

	g.stateMu.Lock()
	defer g.stateMu.Unlock()
	pull := "not run yet"
	switch {
	case g.lastPullError != "":
		pull = "WARNING: " + g.lastPullError
	case g.lastPullAt != "":
		pull = "ok (" + g.lastPullAt + ")"
	}
	push := "not run yet"
	switch {
	case g.lastPushError != "":
		push = "WARNING: " + g.lastPushError
	case g.lastPushAt != "":
		push = "ok (" + g.lastPushAt + ")"
	}
	lines = append(lines, fmt.Sprintf("git sync status: pull=%s; push=%s", pull, push))
	for _, rec := range g.conflicts {
		lines = append(lines, fmt.Sprintf("WARNING: unresolved conflict copy from %s: %s -> %s (review and merge manually)",
			rec.At, rec.Path, rec.ConflictCopy))
	}
	return lines
}
