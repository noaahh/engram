package cryptsync

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// readHead decrypts the remote head with m's key.
func (tm *team) readHead(t *testing.T, m *machine) *tree {
	t.Helper()
	id, err := LoadIdentity(m.idPath)
	if err != nil {
		t.Fatal(err)
	}
	r := &repo{dir: tm.bare, remote: "origin", branch: "main"}
	tr, err := (&Crypt{repo: r}).readTree(id, "main", nil)
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

// decryptHead decrypts the remote head with m's key: the vault the remote
// would give a machine that joins now.
func (tm *team) decryptHead(t *testing.T, m *machine) map[string]string {
	t.Helper()
	tr := tm.readHead(t, m)
	if len(tr.unusable) > 0 || tr.membersErr != nil {
		t.Fatalf("%s cannot read the remote head: %v %v", m.name, tr.unusable, tr.membersErr)
	}
	out := map[string]string{}
	for id, e := range tr.entries {
		out[e.Path] = string(tr.contents[id])
	}
	return out
}

// checkEncryptedToExactly fails unless every remote object and the members
// file are encrypted to exactly the given machines: each decrypts them, and
// every object names the set's digest.
func (tm *team) checkEncryptedToExactly(t *testing.T, ms ...*machine) {
	t.Helper()
	var members []Member
	for _, m := range ms {
		members = append(members, m.member(t))
	}
	want := setDigest(members)
	for _, m := range ms {
		tr := tm.readHead(t, m)
		if tr.membersErr != nil || len(tr.unusable) > 0 {
			t.Fatalf("%s cannot read the remote: %v %v", m.name, tr.membersErr, tr.unusable)
		}
		if setDigest(tr.members) != want {
			var got, exp []string
			for _, x := range tr.members {
				got = append(got, x.Label)
			}
			for _, x := range members {
				exp = append(exp, x.Label)
			}
			t.Fatalf("the members file lists %v, want %v", got, exp)
		}
		for oid, e := range tr.entries {
			if e.To != want {
				t.Fatalf("object %s (%s) is encrypted to another set", oid, e.Path)
			}
		}
	}
}

func conflictCopies(files map[string]string) []string {
	var out []string
	for p := range files {
		if strings.Contains(p, ".conflict-") {
			out = append(out, p)
		}
	}
	return out
}

// Every step of a sync can be cut short by a kill. The next sync must end
// with both machines holding the same vault, every write kept exactly once,
// and a remote that decrypts to that vault.
func TestCrashAtAnyStepIsRepairedByTheNextSync(t *testing.T) {
	t.Parallel()
	steps := []string{
		"apply-after-copies", "apply-after-writes", "pull-before-state", "pull-after-state",
		"push-after-encrypt", "push-after-commit", "push-after-push",
	}
	for _, step := range steps {
		t.Run(step, func(t *testing.T) {
			t.Parallel()
			tm := newTeam(t)
			alice, bob := tm.pair()
			alice.write("Notes/Gone.md", note("to be deleted"))
			alice.write("Notes/Kept.md", note("kept"))
			alice.sync(t)
			bob.sync(t)

			alice.write("Notes/Shared.md", note("alice's edit"))
			alice.write("Notes/FromAlice.md", note("new from alice"))
			alice.remove("Notes/Gone.md")
			alice.sync(t)
			bob.write("Notes/Shared.md", note("bob's edit"))
			bob.write("Notes/FromBob.md", note("new from bob"))
			bob.rename("Notes/Kept.md", "Archive/Kept.md")

			bob.crash(t, step, "sync", "")
			bob.sync(t)
			alice.sync(t)
			bob.sync(t)

			sameFiles(t, alice, bob)
			files := bob.files()
			copies := conflictCopies(files)
			if len(copies) != 1 || files[copies[0]] != note("bob's edit") {
				t.Fatalf("conflict copies %v\n%s", copies, dump(files))
			}
			for p, want := range map[string]string{
				"Notes/Shared.md": note("alice's edit"), "Notes/FromAlice.md": note("new from alice"),
				"Notes/FromBob.md": note("new from bob"), "Archive/Kept.md": note("kept"),
			} {
				if files[p] != want {
					t.Fatalf("%s = %q\n%s", p, files[p], dump(files))
				}
			}
			if _, ok := files["Notes/Gone.md"]; ok {
				t.Fatal("the remote delete was lost")
			}
			if _, ok := files["Notes/Kept.md"]; ok {
				t.Fatal("the rename left the old name")
			}
			if !mapsEqual(tm.decryptHead(t, alice), files) {
				t.Fatalf("remote differs from the vault:\n%s", dump(tm.decryptHead(t, alice)))
			}
			if alice.pending(t) != 0 || bob.pending(t) != 0 {
				t.Fatal("pending changes left")
			}
		})
	}
}

// A write is safe once it is in the vault, before any sync starts.
func TestCrashRightAfterThePlaintextWriteLosesNothing(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	bob.write("Notes/Written.md", note("written, then the process died"))
	bob.reload()
	if bob.pending(t) != 1 {
		t.Fatal("the write is not pending")
	}
	bob.sync(t)
	alice.sync(t)
	if alice.read(t, "Notes/Written.md") != note("written, then the process died") {
		t.Fatal("write lost")
	}
}

func TestCrashDuringJoinIsFinishedByTheNextSync(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	files := map[string]string{}
	for _, n := range []string{"A", "B", "C", "D"} {
		files["Notes/"+n+".md"] = note(n)
	}
	alice := tm.founder("alice", files)
	bob := tm.newMachine("bob")
	bob.write("Notes/Local.md", note("bob had this before joining"))
	alice.add(t, bob)
	bob.c.Hook = func(step string) error {
		if step == "apply-after-copies" {
			return errors.New("killed")
		}
		return nil
	}
	if _, _, err := bob.c.Join(tm.bare, true); err == nil {
		t.Fatal("the hook did not stop the join")
	}
	bob.reload()
	bob.sync(t)
	alice.sync(t)
	sameFiles(t, alice, bob)
	if len(alice.files()) != 5 {
		t.Fatal(dump(alice.files()))
	}
}

func TestCrashDuringAMemberChangeIsRepaired(t *testing.T) {
	t.Parallel()
	for _, step := range []string{"push-after-encrypt", "push-after-commit", "push-after-push"} {
		t.Run("add/"+step, func(t *testing.T) {
			t.Parallel()
			tm := newTeam(t)
			alice, bob := tm.pair()
			carol := tm.newMachine("carol")
			cm := carol.member(t)
			alice.crash(t, step, "add", cm.Recipient+" "+cm.Label)
			// Running the command again finishes the job.
			alice.add(t, carol)
			tm.joinExisting(carol)
			alice.sync(t)
			bob.sync(t)
			sameFiles(t, alice, bob, carol)
			tm.checkEncryptedToExactly(t, alice, bob, carol)
			for _, m := range []*machine{alice, bob, carol} {
				if m.pending(t) != 0 {
					t.Fatalf("%s has pending changes", m.name)
				}
			}
		})
	}
	for _, step := range []string{"push-after-encrypt", "push-after-commit", "push-after-push"} {
		t.Run("remove/"+step, func(t *testing.T) {
			t.Parallel()
			tm := newTeam(t)
			alice, bob := tm.pair()
			alice.crash(t, step, "remove", bob.member(t).Recipient)
			if _, _, err := alice.c.Remove("bob"); err != nil && !strings.Contains(err.Error(), "nothing to remove") {
				t.Fatal(err)
			}
			alice.sync(t)
			tm.checkEncryptedToExactly(t, alice)
			alice.write("Notes/After.md", note("after the removal"))
			alice.sync(t)
			var nm *NotMemberError
			if _, err := bob.c.Sync(); !errors.As(err, &nm) || !strings.Contains(err.Error(), "removed") {
				t.Fatalf("bob still syncs: %v", err)
			}
			if fileExists(filepath.Join(bob.vault, "Notes", "After.md")) {
				t.Fatal("the removed member received a new note")
			}
		})
	}
}

func TestInterruptedInitIsFinishedByRunningItAgain(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice := tm.newMachine("alice")
	alice.write("Notes/A.md", note("a"))
	alice.c.Hook = func(step string) error {
		if step == "push-after-commit" {
			return errors.New("killed")
		}
		return nil
	}
	if _, err := alice.c.Init(tm.bare); err == nil {
		t.Fatal("hook did not stop init")
	}
	alice.reload()
	if _, err := alice.c.Init(tm.bare); err != nil {
		t.Fatal(err)
	}
	if got := tm.decryptHead(t, alice); got["Notes/A.md"] != note("a") {
		t.Fatal(dump(got))
	}
	if _, err := os.Stat(filepath.Join(alice.c.Dir(), ".gitignore")); err != nil {
		t.Fatal("the encrypted repository is not hidden from a vault git repository")
	}
}
