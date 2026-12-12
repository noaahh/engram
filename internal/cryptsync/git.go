package cryptsync

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const gitTimeout = 60 * time.Second

// Private refs in the encrypted repository: the last fetched remote head and
// the commit the next publish builds on. They keep both reachable, so git
// never prunes them.
const (
	remoteRef = "refs/engram/remote"
	baseRef   = "refs/engram/base"
)

// repo drives git on the bare encrypted repository. engram never runs a git
// merge there: git stores and moves ciphertext, and every decision about
// content is made on plaintext. git runs as it does for plain git sync, with
// the user's own configuration, credentials and SSH setup.
type repo struct {
	dir    string
	remote string
	branch string
}

type gitError struct {
	args   []string
	code   int
	stderr string
}

func (e *gitError) Error() string {
	msg := redact(strings.TrimSpace(e.stderr))
	if msg == "" {
		msg = "unknown git error"
	}
	return fmt.Sprintf("git %s failed: %s", e.args[0], msg)
}

var (
	// The user information runs to the last @ of the URL's token, or, when
	// a raw space is in it, to the last @ before the first slash.
	urlUserinfoRE = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)(?:[^\s<>]*|[^/\n]*)@`)
	urlFragmentRE = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://[^\s'"<>#]*#)[^\s'"<>]+`)
	// scp-like addresses and bare user:secret@host pairs.
	scpUserinfoRE = regexp.MustCompile(`([\w.+-]+):[^\s@/'"<>]+@`)
	tokenParamRE  = regexp.MustCompile(`(?i)([?&](?:access_token|private_token|job_token|token|password|passwd|pwd|secret|client_secret|api_key|apikey|key|auth|sig|signature)=)[^&\s'"<>]+`)
	authHeaderRE  = regexp.MustCompile(`(?i)\b((?:proxy-)?authorization|private-token|job-token|deploy-token|set-cookie|cookie|x-api-key)(\s*:\s*)[^\n]*`)
)

// redact removes the user information of URLs and scp-like addresses
// (user names, passwords and tokens), URL fragments, token-like query
// parameters and authorization or cookie headers from git output and remote
// URLs before they reach a warning, the doctor or the terminal. URL schemes
// match in any case.
func redact(s string) string {
	s = authHeaderRE.ReplaceAllString(s, "${1}${2}***")
	s = urlUserinfoRE.ReplaceAllString(s, "${1}***@")
	s = scpUserinfoRE.ReplaceAllString(s, "${1}:***@")
	s = urlFragmentRE.ReplaceAllString(s, "${1}***")
	return tokenParamRE.ReplaceAllString(s, "${1}***")
}

// gitEnv is the user's environment with prompts off and without the
// variables that would point git at another repository than the one engram
// names on the command line.
func gitEnv(extra ...string) []string {
	env := []string{"GIT_TERMINAL_PROMPT=0"}
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		switch name {
		case "GIT_TERMINAL_PROMPT", "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
			"GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR", "GIT_NAMESPACE", "GIT_CEILING_DIRECTORIES":
			continue
		}
		env = append(env, kv)
	}
	return append(env, extra...)
}

func (r *repo) command(ctx context.Context, extraEnv []string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "git", append([]string{"--git-dir", r.dir}, args...)...)
	cmd.Env = gitEnv(extraEnv...)
	cmd.WaitDelay = time.Second
	return cmd
}

func (r *repo) run(stdin []byte, extraEnv []string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), gitTimeout)
	defer cancel()
	cmd := r.command(ctx, extraEnv, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		return nil, &gitError{args: args, code: 124, stderr: fmt.Sprintf("timed out after %s", gitTimeout)}
	}
	if err != nil {
		code := 127
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		}
		msg := stderr.String()
		if msg == "" {
			msg = err.Error()
		}
		return stdout.Bytes(), &gitError{args: args, code: code, stderr: msg}
	}
	return stdout.Bytes(), nil
}

func (r *repo) out(args ...string) (string, error) {
	b, err := r.run(nil, nil, args...)
	return strings.TrimSpace(string(b)), err
}

func (r *repo) exists() bool {
	_, err := os.Stat(filepath.Join(r.dir, "HEAD"))
	return err == nil
}

// initBare creates the bare repository if it is missing and points its
// remote at url. The repository's own configuration keeps the user's
// signing, hooks and automatic pruning away from it: a signature would name
// the person behind a commit, a hook could see or block engram's pushes, and
// pruning could remove the commits the state names.
func (r *repo) initBare(url string) error {
	if !r.exists() {
		if err := os.MkdirAll(r.dir, 0o700); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), gitTimeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, "git", "init", "-q", "--bare", "--template=", "--object-format=sha1", r.dir)
		cmd.Env = gitEnv()
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("git init failed: %s", redact(strings.TrimSpace(string(out))))
		}
		for _, kv := range [][2]string{
			{"commit.gpgSign", "false"},
			{"tag.gpgSign", "false"},
			{"push.gpgSign", "false"},
			{"core.hooksPath", os.DevNull},
			{"gc.auto", "0"},
			{"gc.pruneExpire", "never"},
			{"maintenance.auto", "false"},
		} {
			if _, err := r.run(nil, nil, "config", "--local", kv[0], kv[1]); err != nil {
				return err
			}
		}
		// Keep the folder out of a git repository the vault itself may be.
		if err := os.WriteFile(filepath.Join(r.dir, ".gitignore"), []byte("*\n"), 0o600); err != nil {
			return err
		}
	}
	if url == "" {
		return nil
	}
	if _, err := r.out("remote", "get-url", r.remote); err == nil {
		_, err = r.out("remote", "set-url", r.remote, url)
		return err
	}
	_, err := r.out("remote", "add", r.remote, url)
	return err
}

func (r *repo) remoteURL() string {
	u, err := r.out("remote", "get-url", r.remote)
	if err != nil {
		return ""
	}
	return u
}

// checkFormat makes sure the repository uses SHA-1 object ids, as engram
// creates it, so recorded commits and the remote's ids mean the same thing.
func (r *repo) checkFormat() error {
	format, err := r.out("rev-parse", "--show-object-format")
	if err != nil {
		return err
	}
	if format != "sha1" {
		return fmt.Errorf("the encrypted repository %s uses %s object ids; encrypted sync expects sha1", r.dir, format)
	}
	return nil
}

// fetch fetches the remote branch into remoteRef and returns its commit, or
// "" when the remote has no such branch.
func (r *repo) fetch() (string, error) {
	if err := r.checkFormat(); err != nil {
		return "", err
	}
	_, err := r.run(nil, nil, "fetch", "--quiet", "--no-tags", "--no-write-fetch-head", r.remote,
		"+refs/heads/"+r.branch+":"+remoteRef)
	if err != nil {
		var ge *gitError
		if errors.As(err, &ge) {
			low := strings.ToLower(ge.stderr)
			if strings.Contains(low, "couldn't find remote ref") {
				if r.revParse(remoteRef) != "" {
					if _, err := r.run(nil, nil, "update-ref", "-d", remoteRef); err != nil {
						return "", err
					}
				}
				return "", nil
			}
			if strings.Contains(low, "object format") || strings.Contains(low, "mismatched algorithms") {
				return "", fmt.Errorf("the remote uses a different hash algorithm than the encrypted repository (sha1): %w", err)
			}
		}
		return "", err
	}
	head := r.revParse(remoteRef)
	if head == "" {
		return "", fmt.Errorf("git fetch did not provide branch %s", r.branch)
	}
	return head, nil
}

func (r *repo) revParse(ref string) string {
	out, err := r.out("rev-parse", "-q", "--verify", ref+"^{commit}")
	if err != nil || !isHexOID(out) {
		return ""
	}
	return out
}

// hasCommit reports whether the repository holds commit.
func (r *repo) hasCommit(commit string) bool {
	return isHexOID(commit) && r.revParse(commit) == commit
}

// mergeBase returns the best common ancestor of a and b, or "" when they
// share no history.
func (r *repo) mergeBase(a, b string) (string, error) {
	out, err := r.out("merge-base", a, b)
	if err != nil {
		var ge *gitError
		if errors.As(err, &ge) && ge.code == 1 {
			return "", nil
		}
		return "", err
	}
	if !isHexOID(out) {
		return "", fmt.Errorf("git merge-base returned %q", out)
	}
	return out, nil
}

// mergeBases returns every best common ancestor of the first commit and
// the merge of the others: more than one after criss-cross merges.
func (r *repo) mergeBases(commits ...string) ([]string, error) {
	out, err := r.out(append([]string{"merge-base", "--all"}, commits...)...)
	if err != nil {
		var ge *gitError
		if errors.As(err, &ge) && ge.code == 1 {
			return nil, nil
		}
		return nil, err
	}
	var bases []string
	for _, b := range strings.Fields(out) {
		if !isHexOID(b) {
			return nil, fmt.Errorf("git merge-base returned %q", out)
		}
		bases = append(bases, b)
	}
	return bases, nil
}

// treeOf returns the tree of commit.
func (r *repo) treeOf(commit string) (string, error) {
	out, err := r.out("rev-parse", "--verify", commit+"^{tree}")
	if err == nil && !isHexOID(out) {
		err = fmt.Errorf("git rev-parse returned %q", out)
	}
	return out, err
}

type treeEntry struct {
	mode, kind, oid, path string
}

func (r *repo) lsTree(commit string) ([]treeEntry, error) {
	b, err := r.run(nil, nil, "ls-tree", "-r", "-z", "--full-tree", commit)
	if err != nil {
		return nil, err
	}
	var entries []treeEntry
	for _, item := range bytes.Split(b, []byte{0}) {
		if len(item) == 0 {
			continue
		}
		meta, p, ok := bytes.Cut(item, []byte{'\t'})
		f := strings.Fields(string(meta))
		if !ok || len(f) != 3 {
			return nil, fmt.Errorf("unexpected ls-tree output %q", item)
		}
		entries = append(entries, treeEntry{mode: f[0], kind: f[1], oid: f[2], path: string(p)})
	}
	return entries, nil
}

// catBatch reads blobs by id with one git process, in the order asked. Each
// must be at most limit bytes, so the remote cannot make engram hold more.
func (r *repo) catBatch(oids []string, limit int) ([][]byte, error) {
	out := make([][]byte, 0, len(oids))
	if len(oids) == 0 {
		return out, nil
	}
	for _, oid := range oids {
		if !isHexOID(oid) {
			return nil, fmt.Errorf("malformed object id %q", oid)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), gitTimeout)
	defer cancel()
	cmd := r.command(ctx, nil, "cat-file", "--batch")
	cmd.Stdin = strings.NewReader(strings.Join(oids, "\n") + "\n")
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	br := bufio.NewReader(pipe)
	var readErr error
	for _, oid := range oids {
		header, err := br.ReadString('\n')
		if err != nil {
			readErr = err
			break
		}
		f := strings.Fields(header)
		if len(f) != 3 || f[1] != "blob" {
			readErr = fmt.Errorf("object %s is missing or not a blob", oid)
			break
		}
		size, err := strconv.Atoi(f[2])
		if err != nil || size > limit {
			readErr = fmt.Errorf("object %s is larger than %d bytes", oid, limit)
			break
		}
		data := make([]byte, size+1)
		if _, err := io.ReadFull(br, data); err != nil {
			readErr = err
			break
		}
		out = append(out, data[:size])
	}
	cancel()
	waitErr := cmd.Wait()
	if readErr != nil {
		return nil, readErr
	}
	if waitErr != nil && ctx.Err() == nil {
		return nil, &gitError{args: []string{"cat-file"}, code: 1, stderr: stderr.String()}
	}
	return out, nil
}

// writeBlobs stores blobs and returns their ids, in order, with one process.
func (r *repo) writeBlobs(blobs [][]byte) ([]string, error) {
	if len(blobs) == 0 {
		return nil, nil
	}
	tmp, err := os.MkdirTemp(r.dir, "tmp-blobs-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	var paths []string
	for i, b := range blobs {
		p := filepath.Join(tmp, strconv.Itoa(i))
		if err := os.WriteFile(p, b, 0o600); err != nil {
			return nil, err
		}
		paths = append(paths, p)
	}
	out, err := r.run([]byte(strings.Join(paths, "\n")+"\n"), nil, "hash-object", "-w", "--no-filters", "--stdin-paths")
	if err != nil {
		return nil, err
	}
	oids := strings.Fields(string(out))
	if len(oids) != len(blobs) {
		return nil, fmt.Errorf("git hash-object returned %d ids for %d blobs", len(oids), len(blobs))
	}
	return oids, nil
}

// writeTree builds a tree from a full listing of path to blob id, using a
// throwaway index so nested folders come out right.
func (r *repo) writeTree(files map[string]string) (string, error) {
	f, err := os.CreateTemp(r.dir, "tmp-index-")
	if err != nil {
		return "", err
	}
	index := f.Name()
	f.Close()
	os.Remove(index)
	defer os.Remove(index)
	env := []string{"GIT_INDEX_FILE=" + index}
	var lines strings.Builder
	for p, oid := range files {
		fmt.Fprintf(&lines, "100644 %s\t%s\n", oid, p)
	}
	if _, err := r.run([]byte(lines.String()), env, "update-index", "--add", "--index-info"); err != nil {
		return "", err
	}
	b, err := r.run(nil, env, "write-tree")
	return strings.TrimSpace(string(b)), err
}

// commitTree creates a commit with the neutral identity, date and message.
// Signing is switched off explicitly, since a GPG or SSH signature would
// name the person behind the commit.
func (r *repo) commitTree(tree string, parents ...string) (string, error) {
	env := []string{
		"GIT_AUTHOR_NAME=" + commitName, "GIT_AUTHOR_EMAIL=" + commitEmail, "GIT_AUTHOR_DATE=" + commitDate,
		"GIT_COMMITTER_NAME=" + commitName, "GIT_COMMITTER_EMAIL=" + commitEmail, "GIT_COMMITTER_DATE=" + commitDate,
	}
	args := []string{"commit-tree", "--no-gpg-sign", tree}
	for _, p := range parents {
		if p != "" {
			args = append(args, "-p", p)
		}
	}
	b, err := r.run([]byte(commitMessage), env, append(args, "-F", "-")...)
	return strings.TrimSpace(string(b)), err
}

// errRejected is a push the remote refused because it moved on.
var errRejected = errors.New("push rejected")

// push sends commit to the branch, never forcing. --no-signed keeps git
// from sending a push certificate, which would carry a signing identity,
// a clock and a time zone; --no-verify skips the user's pre-push hook.
func (r *repo) push(commit string) error {
	_, err := r.run(nil, nil, "push", "--quiet", "--no-verify", "--no-signed", r.remote, commit+":refs/heads/"+r.branch)
	if err == nil {
		return r.updateRef(remoteRef, commit)
	}
	var ge *gitError
	if errors.As(err, &ge) {
		s := strings.ToLower(ge.stderr)
		if strings.Contains(s, "non-fast-forward") || strings.Contains(s, "fetch first") || strings.Contains(s, "[rejected]") {
			return errRejected
		}
	}
	return err
}

func (r *repo) updateRef(ref, oid string) error {
	_, err := r.run(nil, nil, "update-ref", ref, oid)
	return err
}

func isHexOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func short(oid string) string {
	if len(oid) > 10 {
		return oid[:10]
	}
	return oid
}

// Redact is redact for the command line.
func Redact(s string) string { return redact(s) }
