package cryptsync

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// --- 2. churn -------------------------------------------------------------------

func TestUnchangedNotesAreNeverReencrypted(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	files := map[string]string{}
	for i := range 20 {
		files[fmt.Sprintf("Notes/N%02d.md", i)] = note(fmt.Sprintf("note %d", i))
	}
	alice := tm.founder("alice", files)
	bob := tm.join(alice, "bob")
	alice.sync(t)

	// age is randomised: the same plaintext never encrypts to the same bytes.
	r, _ := recipientsOf([]Member{alice.member(t)})
	a, _ := encrypt([]byte("same"), r)
	b, _ := encrypt([]byte("same"), r)
	if string(a) == string(b) {
		t.Fatal("age produced identical ciphertexts")
	}

	head := tm.head()
	alice.sync(t)
	bob.sync(t)
	if tm.head() != head {
		t.Fatal("a sync with nothing to do made a commit")
	}
	// Touching a file without changing its bytes is not a change.
	future := time.Now().Add(time.Hour)
	os.Chtimes(filepath.Join(alice.vault, "Notes", "N03.md"), future, future)
	alice.sync(t)
	if tm.head() != head {
		t.Fatal("touching a file made a commit")
	}

	alice.write("Notes/N07.md", note("edited"))
	enc := alice.c.Encrypted.Load()
	alice.sync(t)
	if got := alice.c.Encrypted.Load() - enc; got != 1 {
		t.Fatalf("one edit encrypted %d objects", got)
	}
	diff := runGit(t, "", "--git-dir", tm.bare, "diff-tree", "--name-status", "-r", head, "main")
	if lines := strings.Split(diff, "\n"); len(lines) != 1 || !strings.HasPrefix(lines[0], "M\to/") {
		t.Fatalf("one edit changed:\n%s", diff)
	}
	dec := bob.c.Decrypted.Load()
	bob.sync(t)
	if got := bob.c.Decrypted.Load() - dec; got != 1 {
		t.Fatalf("the receiver decrypted %d objects for one edit", got)
	}
	sameFiles(t, alice, bob)
}

func TestReencryptionByAPeerChangesNothingLocally(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	bob.write("Notes/Two.md", note("two"))
	bob.sync(t)
	alice.sync(t)
	bob.remove("Notes/Two.md") // a pending local delete
	if _, err := alice.c.Reencrypt(); err != nil {
		t.Fatal(err)
	}
	head := tm.head()
	res := bob.sync(t)
	if fileExists(filepath.Join(bob.vault, "Notes", "Two.md")) {
		t.Fatal("re-encryption by a peer undid a local delete")
	}
	if len(res.Warnings) != 0 || len(res.Conflicts) != 0 {
		t.Fatalf("result %+v", res)
	}
	if tm.head() == head {
		t.Fatal("bob's delete was not pushed")
	}
	alice.sync(t)
	sameFiles(t, alice, bob)
	if fileExists(filepath.Join(alice.vault, "Notes", "Two.md")) {
		t.Fatal("delete did not reach alice")
	}
}

// --- 3. names -------------------------------------------------------------------

// A rename made outside engram is a deletion and a new object: files are
// never matched by content, so only those two objects change.
func TestRenameIsADeletionAndANewObject(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	alice.write("Notes/Other.md", note("other"))
	alice.sync(t)
	head := tm.head()
	alice.rename("Notes/Shared.md", "Archive/Renamed.md")
	alice.sync(t)
	diff := runGit(t, "", "--git-dir", tm.bare, "diff-tree", "--name-status", "-r", head, "main")
	lines := strings.Split(diff, "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "A\to/") && !strings.HasPrefix(lines[1], "A\to/") {
		t.Fatalf("a rename changed:\n%s", diff)
	}
	bob.sync(t)
	sameFiles(t, alice, bob)
	if fileExists(filepath.Join(bob.vault, "Notes", "Shared.md")) {
		t.Fatal("old name left on bob")
	}
}

func TestSameTitleCreatedConcurrentlyKeepsBothVersions(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	alice.write("Notes/Idea.md", note("alice's idea"))
	bob.write("Notes/Idea.md", note("bob's idea"))
	alice.sync(t)
	res := bob.sync(t)
	if len(res.Conflicts) != 1 {
		t.Fatalf("result %+v", res)
	}
	if bob.read(t, "Notes/Idea.md") != note("alice's idea") {
		t.Fatal("the remote version does not hold the path")
	}
	cp := res.Conflicts[0].ConflictCopy
	if !strings.HasPrefix(cp, "Notes/Idea.conflict-") || bob.read(t, cp) != note("bob's idea") {
		t.Fatalf("conflict copy %s", cp)
	}
	alice.sync(t)
	sameFiles(t, alice, bob)
	if bob.pending(t) != 0 || alice.pending(t) != 0 {
		t.Fatal("pending left")
	}
}

func TestSameTitleWithSameContentIsAdoptedWithoutConflict(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	alice.write("Notes/Same.md", note("identical"))
	bob.write("Notes/Same.md", note("identical"))
	alice.sync(t)
	head := tm.head()
	res := bob.sync(t)
	if len(res.Conflicts) != 0 || tm.head() != head {
		t.Fatalf("identical creates conflicted or pushed: %+v", res)
	}
	sameFiles(t, alice, bob)
}

func TestConcurrentCreatesNeverConflictOnAnIndex(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	carol := tm.join(alice, "carol")
	for i, m := range []*machine{alice, bob, carol} {
		for j := range 5 {
			m.write(fmt.Sprintf("Notes/%s-%d.md", m.name, j), note(fmt.Sprintf("%d %d", i, j)))
		}
	}
	for _, m := range []*machine{alice, bob, carol, alice, bob} {
		if res := m.sync(t); len(res.Conflicts) != 0 || len(res.Warnings) != 0 {
			t.Fatalf("%s: %+v", m.name, res)
		}
	}
	sameFiles(t, alice, bob, carol)
	if len(alice.files()) != 16 {
		t.Fatalf("%d files", len(alice.files()))
	}
}

// --- 4. merging -----------------------------------------------------------------

func TestConcurrentEditsToDifferentNotesMergeWithoutUserAction(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	alice.write("Notes/A.md", note("a"))
	alice.sync(t)
	bob.sync(t)
	alice.write("Notes/A.md", note("a edited by alice"))
	bob.write("Notes/Shared.md", note("shared edited by bob"))
	alice.sync(t)
	res := bob.sync(t)
	if len(res.Conflicts) != 0 || len(res.Warnings) != 0 {
		t.Fatalf("%+v", res)
	}
	alice.sync(t)
	sameFiles(t, alice, bob)
	if alice.read(t, "Notes/Shared.md") != note("shared edited by bob") || bob.read(t, "Notes/A.md") != note("a edited by alice") {
		t.Fatal("edits lost")
	}
}

func TestConcurrentEditsToTheSameNoteKeepBothVersions(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	alice.write("Notes/Shared.md", note("alice's edit"))
	bob.write("Notes/Shared.md", note("bob's edit"))
	alice.sync(t)
	res := bob.sync(t)
	if len(res.Conflicts) != 1 || !anyContains(res.Warnings, "conflict on Notes/Shared.md") {
		t.Fatalf("%+v", res)
	}
	if bob.read(t, "Notes/Shared.md") != note("alice's edit") || bob.read(t, res.Conflicts[0].ConflictCopy) != note("bob's edit") {
		t.Fatal("versions not kept")
	}
	alice.sync(t)
	sameFiles(t, alice, bob)
	// The same edit on both sides is one edit, not a conflict.
	alice.write("Notes/Shared.md", note("agreed"))
	bob.write("Notes/Shared.md", note("agreed"))
	alice.sync(t)
	if res := bob.sync(t); len(res.Conflicts) != 0 {
		t.Fatalf("identical edits conflicted: %+v", res)
	}
}

func TestEditBeatsDeleteInBothDirections(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	alice.write("Notes/B.md", note("b"))
	alice.sync(t)
	bob.sync(t)

	// Deleted remotely, edited here: the edit stays.
	alice.remove("Notes/Shared.md")
	bob.write("Notes/Shared.md", note("bob edited"))
	alice.sync(t)
	res := bob.sync(t)
	if !anyContains(res.Warnings, "deleted on another machine; kept the local version") || bob.read(t, "Notes/Shared.md") != note("bob edited") {
		t.Fatalf("%+v", res)
	}
	alice.sync(t)
	sameFiles(t, alice, bob)

	// Edited remotely, deleted here: the remote version comes back.
	alice.write("Notes/B.md", note("alice edited b"))
	bob.remove("Notes/B.md")
	alice.sync(t)
	res = bob.sync(t)
	if !anyContains(res.Warnings, "deleted here but changed on another machine") || bob.read(t, "Notes/B.md") != note("alice edited b") {
		t.Fatalf("%+v", res)
	}
	alice.sync(t)
	sameFiles(t, alice, bob)

	// Deleted remotely and untouched here: it goes to the trash, not away.
	alice.remove("Notes/B.md")
	alice.sync(t)
	bob.sync(t)
	if fileExists(filepath.Join(bob.vault, "Notes", "B.md")) {
		t.Fatal("remote delete not applied")
	}
	matches, _ := filepath.Glob(filepath.Join(bob.vault, ".trash", "engram-sync", "*", "Notes", "B.md"))
	if len(matches) != 1 {
		t.Fatalf("deleted note not in the trash: %v", matches)
	}
}

// A rename on one side and an edit on the other keep both versions: the
// edit stays under the old name, the renamed file holds the old text.
func TestRenameVersusEditKeepsBothVersions(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	alice.rename("Notes/Shared.md", "Notes/Moved.md")
	bob.write("Notes/Shared.md", note("bob edited"))
	alice.sync(t)
	res := bob.sync(t)
	if !anyContains(res.Warnings, "kept the local version") || bob.read(t, "Notes/Shared.md") != note("bob edited") ||
		bob.read(t, "Notes/Moved.md") != note("shared") {
		t.Fatalf("%+v %v", res, bob.files())
	}
	alice.sync(t)
	sameFiles(t, alice, bob)

	alice.write("Notes/Moved.md", note("alice edited"))
	bob.rename("Notes/Moved.md", "Notes/Final.md")
	alice.sync(t)
	res = bob.sync(t)
	if !anyContains(res.Warnings, "kept the remote version") || bob.read(t, "Notes/Moved.md") != note("alice edited") ||
		bob.read(t, "Notes/Final.md") != note("shared") {
		t.Fatalf("%+v %v", res, bob.files())
	}
	alice.sync(t)
	sameFiles(t, alice, bob)

	alice.rename("Notes/Final.md", "Notes/ByAlice.md")
	bob.rename("Notes/Final.md", "Notes/ByBob.md")
	alice.sync(t)
	bob.sync(t)
	alice.sync(t)
	sameFiles(t, alice, bob)
	if bob.read(t, "Notes/ByAlice.md") != note("shared") || bob.read(t, "Notes/ByBob.md") != note("shared") {
		t.Fatalf("%v", bob.files())
	}
}

func TestPushRaceIsRejectedAndRetried(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	bob.write("Notes/FromBob.md", note("bob"))
	raced := false
	bob.c.Hook = func(step string) error {
		if step == "push-after-commit" && !raced {
			raced = true
			alice.write("Notes/FromAlice.md", note("alice"))
			alice.sync(t)
		}
		return nil
	}
	res := bob.sync(t)
	if !raced || !res.Pushed {
		t.Fatalf("%+v", res)
	}
	alice.sync(t)
	sameFiles(t, alice, bob)
	if len(alice.files()) != 3 {
		t.Fatal(dump(alice.files()))
	}
}

func TestCaseOnlyRenameReachesThePeer(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	alice.rename("Notes/Shared.md", "Notes/tmp.md")
	alice.rename("Notes/tmp.md", "Notes/shared.md")
	alice.sync(t)
	bob.sync(t)
	if _, ok := bob.files()["Notes/shared.md"]; !ok {
		t.Fatalf("case-only rename did not arrive: %v", bob.files())
	}
	sameFiles(t, alice, bob)
	if alice.pending(t) != 0 || bob.pending(t) != 0 {
		t.Fatal("pending left")
	}
}

func TestCreatesDifferingOnlyInCaseKeepBoth(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	alice.write("Notes/Topic.md", note("alice"))
	bob.write("Notes/topic.md", note("bob"))
	alice.sync(t)
	res := bob.sync(t)
	if len(res.Conflicts) != 1 {
		t.Fatalf("%+v", res)
	}
	alice.sync(t)
	sameFiles(t, alice, bob)
	got := alice.files()
	if got["Notes/Topic.md"] != note("alice") || got[res.Conflicts[0].ConflictCopy] != note("bob") {
		t.Fatal(dump(got))
	}
}

func TestCaseCollisionInsideOneVaultIsRenamedBeforePushing(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	if alice.c.caseInsensitive() {
		t.Skip("needs a case-sensitive file system to hold both names")
	}
	alice.write("Notes/Twin.md", note("upper"))
	alice.write("Notes/twin.md", note("lower"))
	res := alice.sync(t)
	if !anyContains(res.Warnings, "differs only in case") {
		t.Fatalf("%+v", res)
	}
	bob.sync(t)
	sameFiles(t, alice, bob)
	if len(alice.files()) != 3 {
		t.Fatal(dump(alice.files()))
	}
}

// On a case-sensitive file system a copy of a note under a name that
// differs only in case is a second file. A pull never takes it away, even
// with the same bytes and after the host replaced the history; it reaches
// the other machines as a conflict copy.
func TestCaseTwinWithEqualBytesSurvivesAPull(t *testing.T) {
	t.Parallel()
	for _, replace := range []bool{false, true} {
		t.Run(fmt.Sprintf("replaced-%v", replace), func(t *testing.T) {
			t.Parallel()
			tm := newTeam(t)
			alice, bob := tm.pair()
			if alice.c.caseInsensitive() {
				t.Skip("needs a case-sensitive file system to hold both names")
			}
			alice.write("Notes/Twin.md", note("same"))
			alice.sync(t)
			bob.sync(t)
			alice.write("Notes/twin.md", note("same"))
			bob.write("Notes/Other.md", note("bob"))
			bob.sync(t)
			if replace {
				tree := runGit(t, "", "--git-dir", tm.bare, "rev-parse", "main^{tree}")
				commit, err := (&repo{dir: tm.bare}).commitTree(tree, "")
				if err != nil {
					t.Fatal(err)
				}
				tm.rollback(commit)
			}
			alice.sync(t)
			got := alice.files()
			var copies []string
			for p, s := range got {
				if p != "Notes/Twin.md" && s == note("same") {
					copies = append(copies, p)
				}
			}
			if got["Notes/Twin.md"] != note("same") || len(copies) != 1 ||
				(copies[0] != "Notes/twin.md" && !isConflictCopyOf(copies[0], map[string]bool{"Notes/twin.md": true})) {
				t.Fatalf("the second file did not survive:\n%s", dump(got))
			}
			bob.sync(t)
			alice.sync(t)
			sameFiles(t, alice, bob)
			if len(alice.files()) != 4 || alice.pending(t) != 0 || bob.pending(t) != 0 {
				t.Fatal(dump(alice.files()))
			}
		})
	}
}

// A new file named like a conflict copy is not taken for one that an
// interrupted sync wrote when the remote holds the same bytes under a name
// that differs only in case: on a case-sensitive file system both are kept.
func TestCaseTwinNamedLikeAConflictCopy(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	if bob.c.caseInsensitive() {
		t.Skip("needs a case-sensitive file system to hold both names")
	}
	alice.write("Ideas.conflict-20260101-000000", "same\n")
	alice.sync(t)
	bob.write("ideas.conflict-20260101-000000", "same\n")
	bob.sync(t)
	alice.sync(t)
	sameFiles(t, alice, bob)
	n := 0
	for _, s := range bob.files() {
		if s == "same\n" {
			n++
		}
	}
	if n != 2 {
		t.Fatal(dump(bob.files()))
	}
}

func TestFoldersDifferingOnlyInCaseConverge(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	alice.write("Projects/X.md", note("x"))
	bob.write("projects/Y.md", note("y"))
	for range 2 {
		alice.sync(t)
		bob.sync(t)
	}
	if alice.pending(t) != 0 || bob.pending(t) != 0 {
		t.Fatal("pending left: the machines keep renaming")
	}
	head := tm.head()
	alice.sync(t)
	bob.sync(t)
	if tm.head() != head {
		t.Fatal("folder case flaps between machines")
	}
	// Every note arrived, under one spelling or the other.
	for _, m := range []*machine{alice, bob} {
		n := 0
		for p := range m.files() {
			if strings.EqualFold(p, "projects/x.md") || strings.EqualFold(p, "projects/y.md") {
				n++
			}
		}
		if n != 2 {
			t.Fatalf("%s: %v", m.name, m.files())
		}
	}
	if !alice.c.caseInsensitive() {
		sameFiles(t, alice, bob)
	}
}

func TestNeverWritesThroughASymlinkedFolder(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	outside := filepath.Join(tm.tmp, "outside")
	os.MkdirAll(outside, 0o755)
	os.Symlink(outside, filepath.Join(bob.vault, "Linked"))
	alice.write("Linked/dropped.md", note("dropped"))
	alice.write("Notes/Other.md", note("other"))
	alice.sync(t)
	// The one file is reported and waits; the rest syncs.
	res, err := bob.c.Sync()
	if err != nil || !anyContains(res.Warnings, "symlink") {
		t.Fatalf("%v %+v", err, res)
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Fatalf("written outside the vault: %v", entries)
	}
	if bob.read(t, "Notes/Other.md") != note("other") {
		t.Fatal("the other file did not arrive")
	}
	contains(t, doctor(bob), "not synced in this vault: Linked/dropped.md")
	// bob's next push does not delete the file it could not write.
	bob.write("Notes/FromBob.md", note("bob"))
	bob.sync(t)
	alice.sync(t)
	if alice.read(t, "Linked/dropped.md") != note("dropped") {
		t.Fatal("the file bob could not write was deleted for everyone")
	}
	// Once the symlink is gone, the file arrives.
	os.Remove(filepath.Join(bob.vault, "Linked"))
	bob.sync(t)
	if bob.read(t, "Linked/dropped.md") != note("dropped") {
		t.Fatal("the deferred file did not arrive")
	}
	if strings.Contains(doctor(bob), "not synced in this vault") {
		t.Fatal("the deferral was not cleared")
	}
}

func TestHandSaveDuringAnOverwriteIsKept(t *testing.T) {
	t.Parallel()
	for _, moment := range []string{"apply-after-copies"} {
		tm := newTeam(t)
		alice, bob := tm.pair()
		alice.write("Notes/Shared.md", note("alice's version"))
		alice.sync(t)
		saved := false
		bob.c.Hook = func(step string) error {
			if step == moment && !saved {
				saved = true
				bob.write("Notes/Shared.md", note("saved in an editor mid-sync"))
			}
			return nil
		}
		// The sync stops that step, scans again and merges the hand save.
		res, err := bob.c.Sync()
		if err != nil || !saved {
			t.Fatalf("%s: %v", moment, err)
		}
		bob.c.Hook = nil
		if len(res.Conflicts) != 1 || bob.read(t, res.Conflicts[0].ConflictCopy) != note("saved in an editor mid-sync") {
			t.Fatalf("%+v", res)
		}
		alice.sync(t)
		sameFiles(t, alice, bob)
	}
}

// The merge decides the same layout whatever order the ids come in.
func TestMergeDoesNotDependOnIDOrder(t *testing.T) {
	t.Parallel()
	base := map[string]Entry{
		"aa000000000000000000000000000000": {Path: "A.md", SHA256: "1"},
		"bb000000000000000000000000000000": {Path: "B.md", SHA256: "2"},
	}
	remote := map[string]Entry{
		"aa000000000000000000000000000000": {Path: "B2.md", SHA256: "1"},
		"bb000000000000000000000000000000": {Path: "A.md", SHA256: "3"},
		"cc000000000000000000000000000000": {Path: "C.md", SHA256: "4"},
	}
	sc := scan{"A.md": {disk: "A.md", hash: "9"}, "B.md": {disk: "B.md", hash: "2"}, "C.md": {disk: "C.md", hash: "5"}}
	now := time.Unix(0, 0)
	want := merge(base, remote, localView(base, scanResult{files: sc}, "", false), now)
	for seed := range 20 {
		rng := rand.New(rand.NewSource(int64(seed)))
		b2, r2 := map[string]Entry{}, map[string]Entry{}
		rename := map[string]string{}
		for _, id := range sortedIDs(base, remote) {
			rename[id] = fmt.Sprintf("%02x%s", rng.Intn(256), id[2:])
		}
		for id, e := range base {
			b2[rename[id]] = e
		}
		for id, e := range remote {
			r2[rename[id]] = e
		}
		got := merge(b2, r2, localView(b2, scanResult{files: sc}, "", false), now)
		if fmt.Sprint(layout(got)) != fmt.Sprint(layout(want)) {
			t.Fatalf("seed %d: %v != %v", seed, layout(got), layout(want))
		}
	}
}

func layout(p plan) []string {
	var out []string
	for _, t := range p.targets {
		out = append(out, t.path+"="+t.hash)
	}
	return out
}
