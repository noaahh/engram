package cryptsync

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A synced file that grows past 64 MiB is skipped by the scan and must stay
// unchanged on the remote rather than being published as deleted.
func TestOversizeFileIsNotPublishedAsDeleted(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	alice.write("Files/data.bin", "small\n")
	alice.sync(t)
	bob.sync(t)
	big := make([]byte, maxFileBytes+1)
	if err := os.WriteFile(filepath.Join(alice.vault, "Files", "data.bin"), big, 0o644); err != nil {
		t.Fatal(err)
	}
	res := alice.sync(t)
	if !anyContains(res.Warnings, "larger than") {
		t.Fatalf("expected oversize warning: %+v", res)
	}
	bob.sync(t)
	if got, ok := bob.files()["Files/data.bin"]; !ok || got != "small\n" {
		t.Fatalf("oversize file on alice deleted or altered bob's copy: ok=%v got=%q", ok, got)
	}
	if got, ok := tm.decryptHead(t, bob)["Files/data.bin"]; !ok || got != "small\n" {
		t.Fatalf("oversize file on alice deleted remote entry: ok=%v got=%q", ok, got)
	}
}

// A synced file replaced by a symlink, made unreadable, or inside an
// unreadable or symlinked folder is never published as deleted.
func TestUnreadableAndSymlinkedFilesAreNotPublishedAsDeleted(t *testing.T) {
	t.Parallel()
	if os.Getuid() == 0 {
		t.Skip("permission checks require non-root")
	}
	tm := newTeam(t)
	alice, bob := tm.pair()
	alice.write("Notes/Sym.md", note("sym"))
	alice.write("Notes/NoRead.md", note("noread"))
	alice.write("Locked/Inside.md", note("inside"))
	alice.sync(t)
	bob.sync(t)

	// Replace Notes/Sym.md with a symlink.
	outside := filepath.Join(tm.tmp, "outside.md")
	os.WriteFile(outside, []byte("outside\n"), 0o644)
	os.Remove(filepath.Join(alice.vault, "Notes", "Sym.md"))
	os.Symlink(outside, filepath.Join(alice.vault, "Notes", "Sym.md"))

	// Make Notes/NoRead.md unreadable.
	noReadPath := filepath.Join(alice.vault, "Notes", "NoRead.md")
	os.Chmod(noReadPath, 0o000)
	defer os.Chmod(noReadPath, 0o644)

	// Make Locked/ unreadable.
	lockedDir := filepath.Join(alice.vault, "Locked")
	os.Chmod(lockedDir, 0o000)
	defer os.Chmod(lockedDir, 0o755)

	alice.write("Notes/Other.md", note("other"))
	res := alice.sync(t)
	if !res.Pushed {
		t.Fatalf("alice did not push unrelated note: %+v", res)
	}
	bob.sync(t)
	bf := bob.files()
	for _, p := range []string{"Notes/Sym.md", "Notes/NoRead.md", "Locked/Inside.md", "Notes/Other.md"} {
		if _, ok := bf[p]; !ok {
			t.Errorf("%s was deleted on bob", p)
		}
	}
	// Restore permissions and verify a genuine deletion still works.
	os.Chmod(noReadPath, 0o644)
	os.Chmod(lockedDir, 0o755)
	alice.remove("Notes/NoRead.md")
	alice.sync(t)
	bob.sync(t)
	if _, ok := bob.files()["Notes/NoRead.md"]; ok {
		t.Fatal("genuine delete of readable file was not published")
	}
}

// More unwritable files than the bound stop the sync with a plain message.
// It happens most on a large first sync; the files that could be written
// stay, nothing is published, and the next sync continues once the cause is
// fixed.
func TestDeferralBoundIsResumable(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	files := map[string]string{"Notes/Shared.md": note("shared")}
	for i := range 6 {
		files[fmt.Sprintf("Linked/N%d.md", i)] = note(fmt.Sprintf("n%d", i))
		files[fmt.Sprintf("Plain/P%d.md", i)] = note(fmt.Sprintf("p%d", i))
	}
	alice := tm.founder("alice", files)
	bob := tm.newMachine("bob")
	bob.write("Notes/Mine.md", note("bob's own"))
	outside := filepath.Join(tm.tmp, "outside")
	os.MkdirAll(outside, 0o755)
	os.Symlink(outside, filepath.Join(bob.vault, "Linked"))
	alice.add(t, bob)
	bob.c.maxDeferred = 3
	_, _, err := bob.c.Join(tm.bare, true)
	if err == nil || !strings.Contains(err.Error(), "more than the limit of 3") || !strings.Contains(err.Error(), "continues where it stopped") {
		t.Fatalf("expected the deferral bound, got: %v", err)
	}
	if got := bob.files()["Plain/P3.md"]; got != note("p3") {
		t.Fatalf("the writable files were not written: %q", got)
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Fatal("a file was written through the symlink")
	}
	if _, ok := tm.decryptHead(t, alice)["Notes/Mine.md"]; ok {
		t.Fatal("bob published before the sync finished")
	}
	// Again without a fix: the same stop, nothing duplicated.
	if _, err := bob.c.Sync(); err == nil || !strings.Contains(err.Error(), "more than the limit") {
		t.Fatalf("second try: %v", err)
	}
	os.Remove(filepath.Join(bob.vault, "Linked"))
	bob.reload()
	bob.c.maxDeferred = 3
	bob.sync(t)
	alice.sync(t)
	sameFiles(t, alice, bob)
	if len(conflictCopies(bob.files())) != 0 || len(alice.files()) != 14 {
		t.Fatalf("resumed sync left conflict copies or lost files:\n%s", dump(bob.files()))
	}
	if strings.Contains(doctor(bob), "not synced") {
		t.Fatalf("deferrals left:\n%s", doctor(bob))
	}
}

// A few unwritable files are deferred, shown in tool warnings and doctor
// across a restart, and retried by every sync.
func TestDeferredFilesReachToolsAndAreRetried(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	outside := filepath.Join(tm.tmp, "outside")
	os.MkdirAll(outside, 0o755)
	os.Symlink(outside, filepath.Join(bob.vault, "Linked"))
	alice.write("Linked/N.md", note("n"))
	alice.sync(t)
	res := bob.sync(t)
	if !anyContains(res.Warnings, "not synced in this vault: Linked/N.md") {
		t.Fatalf("no deferral warning: %v", res.Warnings)
	}
	bob.reload()
	contains(t, doctor(bob), "not synced in this vault: Linked/N.md", "deferred=1")
	if ws := bob.c.DrainToolWarnings(); !anyContains(ws, "Linked/N.md") {
		t.Fatalf("deferral missing from tool warnings after restart: %v", ws)
	}
	bob.write("Notes/Other.md", note("other"))
	bob.sync(t)
	alice.sync(t)
	if _, ok := alice.files()["Linked/N.md"]; !ok {
		t.Fatal("the deferred file became a deletion")
	}
	os.Remove(filepath.Join(bob.vault, "Linked"))
	bob.sync(t)
	sameFiles(t, alice, bob)
}

// Warnings produced by a background sync (periodic pull / push pending) are
// stored in state rather than dropped, survive restart, and surface in tools
// and doctor.
func TestBackgroundSyncWarningsAreNotDropped(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	alice.write("Notes/Shared.md", note("alice edit"))
	alice.sync(t)
	bob.write("Notes/Shared.md", note("bob edit"))
	// Background sync via PushPending (what pullLoop calls).
	bob.c.PushPending()
	// Restart before any tool call runs.
	bob.reload()
	contains(t, doctor(bob), "conflict on Notes/Shared.md")
	ws := bob.c.DrainToolWarnings()
	if !anyContains(ws, "conflict on Notes/Shared.md") {
		t.Fatalf("background conflict warning was dropped: %v", ws)
	}
	// Once drained by a tool, the one-shot background warning is not repeated.
	if ws2 := bob.c.DrainToolWarnings(); anyContains(ws2, "conflict on Notes/Shared.md") {
		t.Fatalf("background warning was not drained: %v", ws2)
	}
}
