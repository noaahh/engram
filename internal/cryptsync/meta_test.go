package cryptsync

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/noaahh/engram/internal/config"
)

// --- 8. keys --------------------------------------------------------------------

func TestMissingKeyNeverFallsBackToPlaintext(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	head := tm.head()
	os.Rename(bob.idPath, bob.idPath+".away")
	bob.write("Notes/Secret.md", note("must never leave in plaintext"))
	res := bob.c.CommitAndPushLocked(nil, "engram: create Notes/Secret.md")
	if res.Pushed || !anyContains(res.Warnings, "does not exist") || !anyContains(res.Warnings, "saved in the vault but not synced") {
		t.Fatalf("%+v", res)
	}
	if tm.head() != head {
		t.Fatal("something was pushed without a key")
	}
	all := runGit(t, "", "--git-dir", tm.bare, "cat-file", "--batch-all-objects", "--batch")
	if strings.Contains(all, "must never leave") || strings.Contains(all, "Secret") {
		t.Fatal("plaintext reached the remote")
	}
	contains(t, doctor(bob), "does not exist", "nothing ever falls back to plaintext")
	os.Rename(bob.idPath+".away", bob.idPath)
	bob.sync(t)
	alice.sync(t)
	if alice.read(t, "Notes/Secret.md") != note("must never leave in plaintext") {
		t.Fatal("the pending write did not go out once the key was back")
	}
}

func TestUnsafeKeyPermissionsStopSync(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	_, bob := tm.pair()
	os.Chmod(bob.idPath, 0o644)
	if _, err := bob.c.Sync(); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatal(err)
	}
}

func TestWrongKeyReportsItsMemberLineAndLeavesTheVaultAlone(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	alice.write("Notes/New.md", note("new"))
	alice.sync(t)
	before := bob.files()
	os.Remove(bob.idPath)
	other, _ := GenerateIdentity(bob.idPath, "bob-new-laptop")
	_, err := bob.c.Sync()
	if err == nil || !strings.Contains(err.Error(), other.Recipient()) || !strings.Contains(err.Error(), "probably holds another key") {
		t.Fatalf("%v", err)
	}
	if !mapsEqual(before, bob.files()) {
		t.Fatal("the vault changed")
	}
}

// --- 9. metadata ----------------------------------------------------------------

func TestRemoteHoldsOnlyCiphertextAndNeutralMetadata(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice := tm.founder("alice-laptop", map[string]string{
		"Projects/Layoffs Q3.md": note("the reorganisation plan"),
		"Daily/2026-05-01.md":    "short",
	})
	bob := tm.join(alice, "bob-desktop")
	bob.write("Notes/Übersicht.md", strings.Repeat("long text ", 80))
	bob.sync(t)
	alice.sync(t)

	all := runGit(t, "", "--git-dir", tm.bare, "cat-file", "--batch-all-objects", "--batch")
	needles := []string{"Layoffs", "Projects", "Daily", "reorganisation", "Notes", "bersicht", "long text",
		"alice-laptop", "bob-desktop", "age1pq"}
	for _, n := range needles {
		if strings.Contains(all, n) {
			t.Fatalf("the remote holds %q", n)
		}
	}
	log := runGit(t, "", "--git-dir", tm.bare, "log", "--format=%an|%ae|%ad|%cn|%ce|%cd|%s", "--date=raw", "main")
	for _, line := range strings.Split(log, "\n") {
		if line != "engram|engram@invalid|946684800 +0000|engram|engram@invalid|946684800 +0000|sync" {
			t.Fatalf("commit metadata %q", line)
		}
	}
	if bodies := runGit(t, "", "--git-dir", tm.bare, "log", "--format=%b", "main"); strings.TrimSpace(bodies) != "" {
		t.Fatalf("commits carry a body:\n%s", bodies)
	}
	tree := runGit(t, "", "--git-dir", tm.bare, "ls-tree", "-r", "--name-only", "main")
	for _, p := range strings.Split(tree, "\n") {
		if p != membersFile && objectID(p) == "" {
			t.Fatalf("unexpected tree entry %q", p)
		}
	}
	// A 5-byte note and a 900-byte note have the same ciphertext size.
	st, _ := loadState(alice.c.Dir())
	sizes := map[string]string{}
	for _, e := range st.Entries {
		sizes[e.Path] = runGit(t, "", "--git-dir", tm.bare, "cat-file", "-s", e.Blob)
	}
	if sizes["Daily/2026-05-01.md"] != sizes["Notes/Übersicht.md"] {
		t.Fatalf("sizes leak: %v", sizes)
	}
}

func TestCommitSigningConfigurationIsIgnored(t *testing.T) {
	t.Setenv("GIT_CONFIG_COUNT", "2")
	t.Setenv("GIT_CONFIG_KEY_0", "commit.gpgSign")
	t.Setenv("GIT_CONFIG_VALUE_0", "true")
	t.Setenv("GIT_CONFIG_KEY_1", "user.signingKey")
	t.Setenv("GIT_CONFIG_VALUE_1", "nonexistent-key")
	tm := newTeam(t)
	alice := tm.founder("alice", map[string]string{"A.md": "a"})
	alice.write("B.md", "b")
	alice.sync(t)
	raw := runGit(t, "", "--git-dir", tm.bare, "cat-file", "commit", "main")
	if strings.Contains(raw, "gpgsig") {
		t.Fatal("a commit was signed, naming its author")
	}
}

// --- 10. interaction with the rest of engram ------------------------------------

func TestReadOnlyPullsButNeverPushes(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	cfg := *bob.cfg
	cfg.ReadOnly = true
	ro := New(&cfg, &sync.Mutex{}, nil)
	alice.write("Notes/FromAlice.md", note("a"))
	alice.sync(t)
	bob.write("Notes/HandEdit.md", note("typed by hand on a read-only endpoint"))
	head := tm.head()
	if res := ro.CommitAndPushLocked(nil, ""); res.Pushed || res.Changed {
		t.Fatalf("%+v", res)
	}
	if pushed, _ := ro.PushPending(); pushed || tm.head() != head {
		t.Fatal("read-only pushed")
	}
	if res := ro.Pull("test"); !res.Changed || !fileExists(filepath.Join(bob.vault, "Notes", "FromAlice.md")) {
		t.Fatalf("read-only did not pull: %+v", res)
	}
	contains(t, strings.Join(ro.DoctorLines(false), "\n"), "read-only, pull only")
}

func TestManualGitMergeInTheVaultPausesSync(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	runGit(t, bob.vault, "init", "-q")
	os.WriteFile(filepath.Join(bob.vault, ".git", "MERGE_HEAD"), []byte("0000000000000000000000000000000000000000\n"), 0o644)
	alice.write("Notes/Shared.md", note("remote edit"))
	alice.sync(t)
	bob.write("Notes/Shared.md", note("<<<<<<< HEAD\nmine\n=======\ntheirs\n>>>>>>>\n"))
	if _, err := bob.c.Sync(); err == nil || !strings.Contains(err.Error(), "merge that engram did not start") {
		t.Fatal(err)
	}
	if !strings.Contains(bob.read(t, "Notes/Shared.md"), "<<<<<<<") {
		t.Fatal("sync touched a file the person is merging")
	}
	contains(t, doctor(bob), "merge that engram did not start")
	os.Remove(filepath.Join(bob.vault, ".git", "MERGE_HEAD"))
	bob.write("Notes/Shared.md", note("resolved by hand"))
	res := bob.sync(t)
	if len(res.Conflicts) != 1 {
		t.Fatalf("%+v", res)
	}
	// The encrypted repository stays out of the vault's own git status.
	if out := runGit(t, bob.vault, "status", "--porcelain", "--ignored"); strings.Contains(out, "engram-state") || strings.Contains(out, "objects/") {
		t.Fatalf("git status in the vault shows the encrypted repository:\n%s", out)
	}
}

func TestDoctorReportsStateMembersAndProblems(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	bob.write("Notes/Pending.md", note("pending"))
	out := doctor(bob)
	contains(t, out, "crypt sync: enabled", "crypt sync identity: bob", "pending local changes=1",
		"crypt sync members (2)", alice.member(t).Recipient, "this machine", "encrypted to exactly the current members")
	fix := strings.Join(bob.c.DoctorLines(true), "\n")
	contains(t, fix, "pushed pending local changes", "pending local changes=0")
	// A vault that was never initialised says what to do.
	cfg := config.Defaults()
	cfg.Vault = t.TempDir()
	cfg.CryptSync = true
	cfg.CryptIdentity = bob.idPath
	cfg.Normalize()
	fresh := New(&cfg, &sync.Mutex{}, nil)
	contains(t, strings.Join(fresh.DoctorLines(false), "\n"), "engram crypt init")
	if res := fresh.Pull("startup"); !anyContains(res.Warnings, "engram crypt init") {
		t.Fatalf("%+v", res)
	}
}

func TestTwoProcessesNeverSyncAtOnce(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	_, bob := tm.pair()
	unlock, err := flock(bob.c.Dir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if _, err := flock(bob.c.Dir(), 0); err != errBusy {
		t.Fatalf("second lock: %v", err)
	}
}
