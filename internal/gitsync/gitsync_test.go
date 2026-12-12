package gitsync_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/noaahh/engram/internal/config"
	"github.com/noaahh/engram/internal/fsutil"
	"github.com/noaahh/engram/internal/gitsync"
	"github.com/noaahh/engram/internal/server"
	"github.com/noaahh/engram/internal/testutil/fakeqmd"
)

func TestMain(m *testing.M) {
	fakeqmd.RunIfRequested()
	// Keep the developer's git configuration (signing, hooks, templates) out
	// of the test repositories.
	os.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	os.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	os.Exit(m.Run())
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func run(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%v: %v\n%s", args, err, out)
	}
}

func write(t *testing.T, path, text string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o755)
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func must(t *testing.T) func(string, error) string {
	return func(out string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		return out
	}
}

func p(s string) *string { return &s }

func contains(t *testing.T, haystack string, needles ...string) {
	t.Helper()
	for _, n := range needles {
		if !strings.Contains(haystack, n) {
			t.Fatalf("%q not in:\n%s", n, haystack)
		}
	}
}

type repos struct{ tmp, bare, a, b, stub string }

func setupTwoClones(t *testing.T) repos {
	tmp := t.TempDir()
	r := repos{tmp: tmp, bare: filepath.Join(tmp, "origin.git"), a: filepath.Join(tmp, "clone_a"), b: filepath.Join(tmp, "clone_b")}
	run(t, "git", "init", "-q", "--bare", "-b", "main", r.bare)
	seed := filepath.Join(tmp, "seed")
	run(t, "git", "clone", "-q", r.bare, seed)
	git(t, seed, "config", "user.name", "Test")
	git(t, seed, "config", "user.email", "test@example.com")
	os.MkdirAll(filepath.Join(seed, "Daily"), 0o755)
	write(t, filepath.Join(seed, "AGENTS.md"), "vault rules\n")
	write(t, filepath.Join(seed, "Notes", "Shared.md"), "---\ncreated: 2026-01-01\ncategories: [\"[[Home]]\"]\n---\n\nInitial shared content.\n")
	git(t, seed, "add", ".")
	git(t, seed, "commit", "-q", "-m", "initial vault")
	git(t, seed, "push", "-q", "origin", "main")
	run(t, "git", "clone", "-q", r.bare, r.a)
	run(t, "git", "clone", "-q", r.bare, r.b)
	r.stub = fakeqmd.Stub(t, tmp, "qmd", "#!/bin/sh\nexit 0\n")
	return r
}

func syncedServer(t *testing.T, vault, stub string, pullInterval float64, author string) *server.Server {
	t.Helper()
	cfg := config.Defaults()
	cfg.Vault = vault
	cfg.QmdBin = stub
	cfg.QmdBackend = "cli"
	cfg.EmbedDebounce = 9999
	cfg.GitSync = true
	cfg.GitPullInterval = pullInterval
	cfg.GitAuthorName = author
	cfg.GitAuthorEmail = author + "@example.com"
	srv := server.New(&cfg)
	t.Cleanup(srv.Stop)
	return srv
}

func gitOf(srv *server.Server) *gitsync.Git { return srv.Sync.(*gitsync.Git) }

func waitFor(timeout time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return cond()
}

// test_write_propagates_across_clones_and_periodic_pull
func TestWritePropagatesAcrossClonesAndPeriodicPull(t *testing.T) {
	r := setupTwoClones(t)
	srvA := syncedServer(t, r.a, r.stub, 0, "agent-a")
	srvB := syncedServer(t, r.b, r.stub, 0.2, "agent-b")
	srvB.Start(false)
	note := "---\ncreated: 2026-05-01\nup: \"[[Shared]]\"\n---\n\nWritten by clone A.\n"
	res := must(t)(srvA.MemorySave("Notes/FromA.md", note, nil))
	contains(t, res, "created Notes/FromA.md")
	if strings.Contains(res, "WARNINGS") {
		t.Fatal(res)
	}
	contains(t, git(t, r.a, "log", "-1", "--pretty=%s"), "engram: create Notes/FromA.md")
	waitFor(5*time.Second, func() bool { return fsutil.Exists(filepath.Join(r.b, "Notes", "FromA.md")) })
	if read(t, filepath.Join(r.b, "Notes", "FromA.md")) != note {
		t.Fatal("clone B has a different note")
	}
	contains(t, must(t)(srvB.MemoryGet("FromA", 1, 400)), "Written by clone A.")
	contains(t, must(t)(srvB.MemoryDoctor(false)), "git sync: enabled", "tree=clean")
}

// test_pre_write_pull_prevents_silent_overwrite_via_sha256
func TestPreWritePullPreventsSilentOverwriteViaSha256(t *testing.T) {
	r := setupTwoClones(t)
	srvA := syncedServer(t, r.a, r.stub, 0, "agent-a")
	srvB := syncedServer(t, r.b, r.stub, 0, "agent-b")
	sum := sha256.Sum256([]byte(read(t, filepath.Join(r.b, "Notes", "Shared.md"))))
	stale := hex.EncodeToString(sum[:])
	must(t)(srvA.MemoryEdit("Shared", p("Initial shared content."), p("Updated by clone A."), false, nil))
	_, err := srvB.MemorySave("Notes/Shared.md", "---\ncreated: 2026-01-01\ncategories: [\"[[Home]]\"]\n---\n\nStale write from B.\n", &stale)
	if err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("stale overwrite: %v", err)
	}
	contains(t, read(t, filepath.Join(r.b, "Notes", "Shared.md")), "Updated by clone A.")
}

// test_conflicting_concurrent_edit_preserves_both_sides_and_clean_tree
func TestConflictingConcurrentEditPreservesBothSidesAndCleanTree(t *testing.T) {
	r := setupTwoClones(t)
	srvA := syncedServer(t, r.a, r.stub, 0, "agent-a")
	srvB := syncedServer(t, r.b, r.stub, 0, "agent-b")
	sharedB := filepath.Join(r.b, "Notes", "Shared.md")
	write(t, sharedB, "---\ncreated: 2026-01-01\ncategories: [\"[[Home]]\"]\n---\n\nConcurrent edit from B.\n")
	git(t, r.b, "config", "user.name", "agent-b")
	git(t, r.b, "config", "user.email", "b@example.com")
	git(t, r.b, "add", "Notes/Shared.md")
	git(t, r.b, "commit", "-q", "-m", "local edit from B")
	must(t)(srvA.MemoryEdit("Shared", p("Initial shared content."), p("Concurrent edit from A."), false, nil))

	res := gitOf(srvB).Pull("test-conflict")
	if !res.Changed || len(res.Conflicts) != 1 {
		t.Fatalf("pull %+v", res)
	}
	copyPath := filepath.Join(r.b, res.Conflicts[0].ConflictCopy)
	canonical, conflict := read(t, sharedB), read(t, copyPath)
	contains(t, canonical, "Concurrent edit from A.")
	contains(t, conflict, "Concurrent edit from B.")
	if strings.Contains(canonical, "<<<<<<<") || strings.Contains(conflict, "<<<<<<<") {
		t.Fatal("conflict markers left")
	}
	if s := git(t, r.b, "status", "--porcelain"); s != "" {
		t.Fatalf("dirty tree: %s", s)
	}
	if fsutil.Exists(filepath.Join(r.b, ".git", "MERGE_HEAD")) {
		t.Fatal("merge left half done")
	}
	contains(t, must(t)(srvB.MemoryDoctor(false)), "unresolved conflict copy", res.Conflicts[0].ConflictCopy)

	must(t)(srvB.MemoryDoctor(true))
	gitOf(srvA).Pull("sync-after-conflict")
	if s := git(t, r.a, "status", "--porcelain"); s != "" {
		t.Fatalf("dirty tree on A: %s", s)
	}
	if read(t, filepath.Join(r.a, res.Conflicts[0].ConflictCopy)) != conflict {
		t.Fatal("A did not receive the conflict copy")
	}
}

// A remote that plants symlinks at the names the next conflict copies will
// get must not have the local version written through them.
func TestConflictCopyIsNeverWrittenThroughASymlink(t *testing.T) {
	r := setupTwoClones(t)
	outside := filepath.Join(r.tmp, "outside")
	os.MkdirAll(outside, 0o755)
	srvB := syncedServer(t, r.b, r.stub, 0, "agent-b")
	write(t, filepath.Join(r.b, "Notes", "Shared.md"), note("local edit from B"))
	git(t, r.b, "config", "user.name", "agent-b")
	git(t, r.b, "config", "user.email", "b@example.com")
	git(t, r.b, "commit", "-q", "-am", "local edit from B")

	git(t, r.a, "config", "user.name", "remote")
	git(t, r.a, "config", "user.email", "remote@example.com")
	write(t, filepath.Join(r.a, "Notes", "Shared.md"), note("remote edit"))
	now := time.Now().UTC()
	var planted []string
	for i := range 60 {
		stamp := now.Add(time.Duration(i) * time.Second).Format("20060102-150405")
		for _, tag := range []string{stamp, stamp + "-1"} {
			name := "Notes/Shared.conflict-" + tag + ".md"
			if err := os.Symlink(filepath.Join(outside, tag+".md"), filepath.Join(r.a, name)); err != nil {
				t.Fatal(err)
			}
			planted = append(planted, name)
		}
	}
	git(t, r.a, "add", "-A")
	git(t, r.a, "commit", "-q", "-m", "remote edit and symlinks")
	git(t, r.a, "push", "-q", "origin", "main")

	res := gitOf(srvB).Pull("test-conflict")
	if len(res.Conflicts) != 1 {
		t.Fatalf("pull %+v", res)
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Fatalf("written outside the vault: %v", entries)
	}
	copyRel := res.Conflicts[0].ConflictCopy
	if slices.Contains(planted, copyRel) {
		t.Fatalf("conflict copy took a planted name: %s", copyRel)
	}
	if st, err := os.Lstat(filepath.Join(r.b, copyRel)); err != nil || !st.Mode().IsRegular() {
		t.Fatalf("conflict copy %s: %v", copyRel, err)
	}
	contains(t, read(t, filepath.Join(r.b, copyRel)), "local edit from B")
}

// test_push_failure_never_loses_local_write_and_surfaces_warning
func TestPushFailureNeverLosesLocalWriteAndSurfacesWarning(t *testing.T) {
	r := setupTwoClones(t)
	srvA := syncedServer(t, r.a, r.stub, 0, "agent-a")
	git(t, r.a, "remote", "set-url", "origin", filepath.Join(r.tmp, "nonexistent.git"))
	res := must(t)(srvA.MemorySave("Notes/Offline.md", "---\ncreated: 2026-06-01\nup: \"[[Shared]]\"\n---\n\nSaved while offline.\n", nil))
	contains(t, res, "created Notes/Offline.md", "WARNINGS:", "git push failed")
	if !fsutil.IsFile(filepath.Join(r.a, "Notes", "Offline.md")) || git(t, r.a, "status", "--porcelain") != "" {
		t.Fatal("the write is not committed")
	}
	contains(t, git(t, r.a, "log", "-1", "--pretty=%s"), "engram: create Notes/Offline.md")
	contains(t, must(t)(srvA.MemoryDoctor(false)), "WARNING:", "ahead 1")
	git(t, r.a, "remote", "set-url", "origin", r.bare)
	contains(t, must(t)(srvA.MemoryDoctor(true)), "pushed pending local commits", "ahead 0")
}

// test_push_rejected_non_ff_reconciles_and_pushes
func TestPushRejectedNonFFReconcilesAndPushes(t *testing.T) {
	r := setupTwoClones(t)
	srvA := syncedServer(t, r.a, r.stub, 0, "agent-a")
	srvB := syncedServer(t, r.b, r.stub, 0, "agent-b")
	sharedB := filepath.Join(r.b, "Notes", "Shared.md")
	write(t, sharedB, "---\ncreated: 2026-01-01\ncategories: [\"[[Home]]\"]\n---\n\nRace write from B.\n")
	must(t)(srvA.MemoryEdit("Shared", p("Initial shared content."), p("Race write from A."), false, nil))

	res := gitOf(srvB).CommitAndPush([]string{sharedB}, "engram: edit Notes/Shared.md")
	if !res.Committed || !res.Pushed || len(res.Conflicts) != 1 {
		t.Fatalf("result %+v", res)
	}
	if !slices.ContainsFunc(res.Warnings, func(w string) bool { return strings.Contains(w, "git sync conflict") }) {
		t.Fatalf("warnings %v", res.Warnings)
	}
	if s := git(t, r.b, "status", "--porcelain"); s != "" {
		t.Fatalf("dirty tree: %s", s)
	}
	rel := res.Conflicts[0].ConflictCopy
	contains(t, read(t, sharedB), "Race write from A.")
	contains(t, read(t, filepath.Join(r.b, rel)), "Race write from B.")
	gitOf(srvA).Pull("post-race")
	if read(t, filepath.Join(r.a, rel)) != read(t, filepath.Join(r.b, rel)) {
		t.Fatal("conflict copy differs between clones")
	}
}

// test_periodic_sync_pushes_commits_left_behind
func TestPeriodicSyncPushesCommitsLeftBehind(t *testing.T) {
	r := setupTwoClones(t)
	git(t, r.a, "config", "user.name", "Test")
	git(t, r.a, "config", "user.email", "test@example.com")
	write(t, filepath.Join(r.a, "Notes", "Offline.md"), "written while the remote was unreachable\n")
	git(t, r.a, "add", ".")
	git(t, r.a, "commit", "-q", "-m", "local commit that was never pushed")
	local := git(t, r.a, "rev-parse", "HEAD")
	if git(t, r.bare, "rev-parse", "main") == local {
		t.Fatal("setup: the commit is already pushed")
	}
	srv := syncedServer(t, r.a, r.stub, 0.2, "agent")
	srv.Start(false)
	waitFor(10*time.Second, func() bool { return git(t, r.bare, "rev-parse", "main") == local })
	srv.Stop()
	if git(t, r.bare, "rev-parse", "main") != local {
		t.Fatal("the left-behind commit was not pushed")
	}
}

// --- regression tests for the security review ---------------------------------

func note(body string) string {
	return "---\ncreated: 2026-01-01\ncategories: [\"[[Home]]\"]\n---\n\n" + body + "\n"
}

var otherClones atomic.Int64

// remoteEdit pushes an edit to the remote from a throwaway clone.
func remoteEdit(t *testing.T, r repos, rel, body string) {
	other := filepath.Join(r.tmp, fmt.Sprintf("other-%d", otherClones.Add(1)))
	run(t, "git", "clone", "-q", r.bare, other)
	write(t, filepath.Join(other, rel), note(body))
	git(t, other, "add", "--", rel)
	git(t, other, "-c", "user.name=o", "-c", "user.email=o@e", "commit", "-q", "-m", "remote edit")
	git(t, other, "push", "-q", "origin", "main")
}

func localCommit(t *testing.T, clone, rel, body string) {
	write(t, filepath.Join(clone, rel), note(body))
	git(t, clone, "add", "--", rel)
	git(t, clone, "-c", "user.name=l", "-c", "user.email=l@e", "commit", "-q", "-m", "local edit")
}

// test_engram_commit_leaves_unrelated_staged_changes_alone
func TestEngramCommitLeavesUnrelatedStagedChangesAlone(t *testing.T) {
	r := setupTwoClones(t)
	srv := syncedServer(t, r.a, r.stub, 0, "agent")
	write(t, filepath.Join(r.a, "private-draft.txt"), "half-finished draft\n")
	git(t, r.a, "add", "private-draft.txt")
	res := must(t)(srv.MemorySave("Notes/New.md", note("new [[Home]]"), nil))
	if strings.Contains(res, "WARNINGS") {
		t.Fatal(res)
	}
	if got := strings.Fields(git(t, r.a, "show", "--name-only", "--format=", "HEAD")); !slices.Equal(got, []string{"Notes/New.md"}) {
		t.Fatalf("committed %v", got)
	}
	if strings.Contains(git(t, r.bare, "ls-tree", "-r", "--name-only", "main"), "private-draft.txt") {
		t.Fatal("the staged draft was pushed")
	}
	if got := git(t, r.a, "diff", "--cached", "--name-only"); got != "private-draft.txt" {
		t.Fatalf("staged %q", got)
	}
}

func TestNoteNamedLikeAPathspecCommitsOnlyItself(t *testing.T) {
	r := setupTwoClones(t)
	// A person's uncommitted work sits next to the note: an edit to a tracked
	// note and an untracked draft, both matched by the glob "Notes/*.md".
	write(t, filepath.Join(r.a, "Notes", "Shared.md"), note("my uncommitted edit [[Home]]"))
	write(t, filepath.Join(r.a, "Notes", "Diary.md"), note("untracked diary [[Home]]"))
	// A global pathspec setting in engram's own environment must not undo the
	// literal one (git refuses the two together).
	t.Setenv("GIT_GLOB_PATHSPECS", "1")
	srv := syncedServer(t, r.a, r.stub, 0, "agent")
	for _, name := range []string{"Notes/*.md", "Notes/[DS]*.md"} {
		res := must(t)(srv.MemorySave(name, note("glob-named [[Home]]"), nil))
		if strings.Contains(res, "WARNINGS") {
			t.Fatal(res)
		}
		if got := strings.Split(git(t, r.a, "show", "--name-only", "--format=", "HEAD"), "\n"); !slices.Equal(got, []string{name}) {
			t.Fatalf("%s: committed %q", name, got)
		}
	}
	if got := git(t, r.bare, "ls-tree", "-r", "--name-only", "main"); got != "AGENTS.md\nNotes/*.md\nNotes/Shared.md\nNotes/[DS]*.md" {
		t.Fatalf("remote tree %q", got)
	}
	if strings.Contains(git(t, r.bare, "show", "main:Notes/Shared.md"), "uncommitted") {
		t.Fatal("the uncommitted edit was pushed")
	}
	if got := git(t, r.a, "status", "--porcelain"); got != "M Notes/Shared.md\n?? Notes/Diary.md" {
		t.Fatalf("status %q", got)
	}
}

// test_merge_started_by_a_person_is_never_aborted
func TestMergeStartedByAPersonIsNeverAborted(t *testing.T) {
	r := setupTwoClones(t)
	remoteEdit(t, r, "Notes/Shared.md", "remote")
	localCommit(t, r.a, "Notes/Shared.md", "local")
	exec.Command("git", "-C", r.a, "-c", "user.name=u", "-c", "user.email=u@e", "pull", "-q", "--no-rebase").Run()
	mergeHead := filepath.Join(r.a, ".git", "MERGE_HEAD")
	if !fsutil.Exists(mergeHead) {
		t.Fatal("setup: no merge in progress")
	}
	resolved := note("carefully merged by hand")
	shared := filepath.Join(r.a, "Notes", "Shared.md")
	write(t, shared, resolved)

	srv := syncedServer(t, r.a, r.stub, 0, "agent")
	srv.Start(false)
	if !fsutil.Exists(mergeHead) || read(t, shared) != resolved {
		t.Fatal("start-up touched the merge")
	}
	res := must(t)(srv.MemorySave("Notes/During.md", note("written mid-merge [[Home]]"), nil))
	contains(t, res, "merge that engram did not start")
	if !fsutil.IsFile(filepath.Join(r.a, "Notes", "During.md")) || !fsutil.Exists(mergeHead) || read(t, shared) != resolved {
		t.Fatal("the write or the merge was lost")
	}
	contains(t, must(t)(srv.MemoryDoctor(false)), "MERGE IN PROGRESS", "merge that engram did not start")
}

// test_interrupted_engram_merge_is_cleaned_up
func TestInterruptedEngramMergeIsCleanedUp(t *testing.T) {
	r := setupTwoClones(t)
	remoteEdit(t, r, "Notes/Shared.md", "remote")
	localCommit(t, r.a, "Notes/Shared.md", "local")
	git(t, r.a, "fetch", "-q", "origin")
	exec.Command("git", "-C", r.a, "-c", "user.name=u", "-c", "user.email=u@e", "merge", "--no-edit", "origin/main").Run()
	if !fsutil.Exists(filepath.Join(r.a, ".git", "MERGE_HEAD")) {
		t.Fatal("setup: no merge in progress")
	}
	write(t, filepath.Join(r.a, ".git", gitsync.MergeMarker), "crashed\n")

	srv := syncedServer(t, r.a, r.stub, 0, "agent")
	res := gitOf(srv).Pull("startup")
	if !slices.ContainsFunc(res.Warnings, func(w string) bool { return strings.Contains(w, "interrupted engram merge") }) {
		t.Fatalf("warnings %v", res.Warnings)
	}
	if fsutil.Exists(filepath.Join(r.a, ".git", "MERGE_HEAD")) || fsutil.Exists(filepath.Join(r.a, ".git", gitsync.MergeMarker)) {
		t.Fatal("merge state left behind")
	}
	if len(res.Conflicts) != 1 || git(t, r.a, "status", "--porcelain") != "" {
		t.Fatalf("result %+v", res)
	}
}

// test_conflict_on_non_ascii_file_name_is_resolved
func TestConflictOnNonASCIIFileNameIsResolved(t *testing.T) {
	r := setupTwoClones(t)
	rel := "Notes/Übersicht.md"
	localCommit(t, r.a, rel, "base")
	git(t, r.a, "push", "-q", "origin", "main")
	remoteEdit(t, r, rel, "remote edit")
	localCommit(t, r.a, rel, "local edit")

	srv := syncedServer(t, r.a, r.stub, 0, "agent")
	res := gitOf(srv).Pull("manual")
	if len(res.Conflicts) != 1 {
		t.Fatalf("warnings %v", res.Warnings)
	}
	copyPath := filepath.Join(r.a, res.Conflicts[0].ConflictCopy)
	if !strings.HasPrefix(filepath.Base(copyPath), "Übersicht.conflict-") {
		t.Fatalf("conflict copy %s", copyPath)
	}
	contains(t, read(t, copyPath), "local edit")
	contains(t, read(t, filepath.Join(r.a, rel)), "remote edit")
	if s := git(t, r.a, "status", "--porcelain"); s != "" {
		t.Fatalf("dirty tree: %s", s)
	}
}

// test_vault_reached_through_a_symlink_commits_writes
func TestVaultReachedThroughASymlinkCommitsWrites(t *testing.T) {
	r := setupTwoClones(t)
	link := filepath.Join(r.tmp, "vault-link")
	os.Symlink(r.a, link)
	srv := syncedServer(t, link, r.stub, 0, "agent")
	for _, res := range []string{
		must(t)(srv.MemorySave("Notes/Via.md", note("x [[Home]]"), nil)),
		must(t)(srv.MemoryAppendDaily("entry", p("2026-01-03"))),
	} {
		if strings.Contains(res, "WARNINGS") {
			t.Fatal(res)
		}
	}
	if s := git(t, r.a, "status", "--porcelain"); s != "" {
		t.Fatalf("dirty tree: %s", s)
	}
	contains(t, git(t, r.bare, "ls-tree", "-r", "--name-only", "main"), "Notes/Via.md", "Daily/2026-01-03.md")
}

// test_git_timeout_after_local_commit_is_a_warning
func TestGitTimeoutAfterLocalCommitIsAWarning(t *testing.T) {
	r := setupTwoClones(t)
	srv := syncedServer(t, r.a, r.stub, 0, "agent")
	g := gitOf(srv)
	real := g.Exec
	g.Exec = func(ctx context.Context, argv, env []string) ([]byte, []byte, error) {
		if slices.Contains(argv, "push") {
			return nil, nil, context.DeadlineExceeded
		}
		return real(ctx, argv, env)
	}
	res := must(t)(srv.MemorySave("Notes/Slow.md", note("x [[Home]]"), nil))
	contains(t, res, "created Notes/Slow.md", "git push failed", "timed out")
	contains(t, git(t, r.a, "log", "-1", "--pretty=%s"), "engram: create Notes/Slow.md")
}

// test_merge_blocked_by_uncommitted_change_names_the_file
func TestMergeBlockedByUncommittedChangeNamesTheFile(t *testing.T) {
	r := setupTwoClones(t)
	remoteEdit(t, r, "Notes/Shared.md", "remote")
	localCommit(t, r.a, "Notes/Other.md", "local other")
	write(t, filepath.Join(r.a, "Notes", "Shared.md"), note("left uncommitted by a crash"))
	srv := syncedServer(t, r.a, r.stub, 0, "agent")
	res := gitOf(srv).Pull("manual")
	if !slices.ContainsFunc(res.Warnings, func(w string) bool {
		return strings.Contains(w, "Notes/Shared.md") && strings.Contains(w, "commit or discard")
	}) {
		t.Fatalf("warnings %v", res.Warnings)
	}
	contains(t, read(t, filepath.Join(r.a, "Notes", "Shared.md")), "left uncommitted")
}
