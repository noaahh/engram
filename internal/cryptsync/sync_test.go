package cryptsync

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// Creates, edits, deletes and renames reach every machine, and the
// decrypted remote equals the vaults.
func TestChangesPropagateToEveryMachine(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	a := tm.founder("a", map[string]string{"Hello.md": "hello\n", "Notes/Plan.md": "plan\n", "Attachments/pic.png": "\x89PNG"})
	b := tm.join(a, "b")
	c := tm.join(a, "c")
	b.sync(t)
	for _, m := range []*machine{b, c} {
		sameFiles(t, m.name, a.files(t), m.files(t))
	}

	a.write(t, "Notes/New.md", "new\n")
	b.write(t, "Hello.md", "hello again\n")
	c.write(t, "Notes/Plan.md", "plan v2\n")
	for range 2 {
		for _, m := range []*machine{a, b, c} {
			m.sync(t)
		}
	}
	want := map[string]string{"Hello.md": "hello again\n", "Notes/Plan.md": "plan v2\n", "Notes/New.md": "new\n", "Attachments/pic.png": "\x89PNG"}
	for _, m := range []*machine{a, b, c} {
		sameFiles(t, m.name, want, m.files(t))
	}

	// Delete and rename on b.
	removeFile(t, b, "Notes/New.md")
	renameFile(t, b, "Hello.md", "Archive/Hello.md")
	b.sync(t)
	a.sync(t)
	c.sync(t)
	want = map[string]string{"Archive/Hello.md": "hello again\n", "Notes/Plan.md": "plan v2\n", "Attachments/pic.png": "\x89PNG"}
	for _, m := range []*machine{a, b, c} {
		sameFiles(t, m.name, want, m.files(t))
	}
	if exists(a.path("Notes/New.md")) || exists(a.path("Hello.md")) {
		t.Fatal("deleted files are still on a")
	}
	sameFiles(t, "remote", want, tm.remoteFiles(t, a.keyring(t)))
}

// Both texts of a note two machines changed survive on every machine, the
// remote version at the path and the other as a conflict copy.
func TestConcurrentEditsOfOneNoteKeepBothTexts(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	a := tm.founder("a", map[string]string{"Plan.md": "base\n", "Other.md": "x\n"})
	b := tm.join(a, "b")
	a.write(t, "Plan.md", "from a\n")
	b.write(t, "Plan.md", "from b\n")
	b.write(t, "Other.md", "y\n") // a different note never conflicts
	a.sync(t)
	res := b.sync(t)
	a.sync(t)
	if len(res.Conflicts) != 1 || res.Conflicts[0].Path != "Plan.md" {
		t.Fatalf("conflicts: %+v", res.Conflicts)
	}
	for _, m := range []*machine{a, b} {
		f := m.files(t)
		if f["Plan.md"] != "from a\n" || f["Other.md"] != "y\n" {
			t.Fatalf("%s: %v", m.name, f)
		}
		if cc := conflictCopies(f, "Plan.md"); len(cc) != 1 || cc[0] != "from b\n" {
			t.Fatalf("%s conflict copies: %v", m.name, cc)
		}
	}
	sameFiles(t, "a and b", a.files(t), b.files(t))
}

// An edit beats a deletion on either side, and two machines creating the
// same note are one note when the text is equal and two texts otherwise.
func TestEditBeatsDeleteAndSamePathCreates(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	a := tm.founder("a", map[string]string{"One.md": "1\n", "Two.md": "2\n"})
	b := tm.join(a, "b")
	removeFile(t, a, "One.md")
	b.write(t, "One.md", "1 edited\n")
	a.write(t, "Two.md", "2 edited\n")
	removeFile(t, b, "Two.md")
	a.write(t, "Same.md", "same\n")
	b.write(t, "Same.md", "same\n")
	a.write(t, "Diff.md", "a's\n")
	b.write(t, "Diff.md", "b's\n")
	a.sync(t)
	b.sync(t)
	a.sync(t)
	for _, m := range []*machine{a, b} {
		f := m.files(t)
		if f["One.md"] != "1 edited\n" || f["Two.md"] != "2 edited\n" || f["Same.md"] != "same\n" {
			t.Fatalf("%s: %v", m.name, f)
		}
		if len(conflictCopies(f, "Same.md")) != 0 {
			t.Fatalf("%s: equal creates made a conflict copy", m.name)
		}
		if f["Diff.md"] != "a's\n" || strings.Join(conflictCopies(f, "Diff.md"), "") != "b's\n" {
			t.Fatalf("%s: %v", m.name, f)
		}
	}
	sameFiles(t, "a and b", a.files(t), b.files(t))
}

// A note edited in the vault after the mirror out and before the mirror in
// is not overwritten; the edit goes out and the incoming version is kept.
func TestEditDuringSyncIsNotOverwritten(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	a := tm.founder("a", map[string]string{"Note.md": "v1\n"})
	b := tm.join(a, "b")
	a.write(t, "Note.md", "v2 from a\n")
	a.sync(t)
	b.c.Hook = func(step string) error {
		if step == "merge" {
			b.write(t, "Note.md", "edited on b during sync\n")
		}
		return nil
	}
	b.sync(t)
	b.c.Hook = nil
	if got := b.read("Note.md"); got != "edited on b during sync\n" {
		t.Fatalf("edit overwritten: %q", got)
	}
	b.sync(t)
	a.sync(t)
	for _, m := range []*machine{a, b} {
		f := m.files(t)
		if f["Note.md"] != "edited on b during sync\n" || strings.Join(conflictCopies(f, "Note.md"), "") != "v2 from a\n" {
			t.Fatalf("%s: %v", m.name, f)
		}
	}
}

// An unchanged note is not encrypted again and a sync with no change makes
// no commit.
func TestUnchangedNotesMakeNoCommit(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	a := tm.founder("a", map[string]string{"A.md": "a\n", "B.md": "b\n"})
	head := gitT(t, tm.bare, "rev-parse", "main")
	blobA := gitT(t, tm.bare, "rev-parse", "main:"+a.keyring(t).objectPath("A.md"))
	a.sync(t)
	a.reload(false)
	a.sync(t)
	if gitT(t, tm.bare, "rev-parse", "main") != head {
		t.Fatal("a sync without changes made a commit")
	}
	a.write(t, "B.md", "b2\n")
	a.sync(t)
	if gitT(t, tm.bare, "rev-parse", "main:"+a.keyring(t).objectPath("A.md")) != blobA {
		t.Fatal("an unchanged note was encrypted again")
	}
}

// log lists the versions of a note and show prints an overwritten one.
func TestLogAndShowRecoverAnOverwrittenVersion(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	a := tm.founder("a", map[string]string{"Notes/Plan.md": "first version\n"})
	a.write(t, "Notes/Plan.md", "second version\n")
	a.sync(t)
	removeFile(t, a, "Notes/Plan.md")
	a.sync(t)
	log, err := a.c.Log("Notes/Plan.md")
	if err != nil || len(log) != 3 || !strings.HasSuffix(log[0], "deleted") || !strings.HasSuffix(log[2], "created") {
		t.Fatalf("log: %v %v", log, err)
	}
	got, err := a.c.Show(strings.Fields(log[2])[0], "Notes/Plan.md")
	if err != nil || string(got) != "first version\n" {
		t.Fatalf("show: %q %v", got, err)
	}
	if _, err := a.c.Show("HEAD", "Notes/Plan.md"); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("show of a deleted note: %v", err)
	}
	if _, err := a.c.Show("--output=/tmp/x", "Notes/Plan.md"); err == nil {
		t.Fatal("an option was taken as a revision")
	}
}

// Read-only mode pulls and mirrors in but never commits or pushes.
func TestReadOnlyPullsButNeverPushes(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	a := tm.founder("a", map[string]string{"A.md": "a\n"})
	b := tm.join(a, "b")
	b.reload(true)
	a.write(t, "A.md", "a2\n")
	a.sync(t)
	b.write(t, "Local.md", "local only\n")
	head := gitT(t, tm.bare, "rev-parse", "main")
	b.sync(t)
	if b.read("A.md") != "a2\n" || gitT(t, tm.bare, "rev-parse", "main") != head {
		t.Fatal("read-only did not pull or did push")
	}
	if gitT(t, b.c.Dir(), "rev-parse", "HEAD") != head {
		t.Fatal("read-only committed locally")
	}
	if _, _, err := b.c.Add(a.id(t).Recipient(), "x"); err == nil {
		t.Fatal("read-only accepted a member change")
	}
	b.reload(false)
	b.sync(t)
	a.sync(t)
	if a.read("Local.md") != "local only\n" {
		t.Fatal("the read-only machine's file did not go out once writable")
	}
}

var errStop = errors.New("stop")

// When both sides change a note whose name leaves little room, the
// conflict copy's name is shortened to fit, and `log` lists the commit of
// the losing side of the merge, where `show` finds its text.
func TestConflictCopyOfLongNameAndLogOfBothSides(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	long := strings.Repeat("x", 240) + ".md"
	a := tm.founder("a", map[string]string{long: "base\n"})
	b := tm.join(a, "b")
	a.write(t, long, "base\nfrom a\n")
	a.sync(t)
	b.write(t, long, "base\nfrom b\n")
	b.sync(t)
	files := b.files(t)
	if len(files) != 2 || files[long] != "base\nfrom a\n" || !strings.Contains(fmt.Sprint(files), "conflict-") || !strings.Contains(fmt.Sprint(files), "from b") {
		t.Fatalf("conflict copy: %q", files)
	}
	lines, err := b.c.Log(long)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, l := range lines {
		if out, err := b.c.Show(strings.Fields(l)[0], long); err == nil && string(out) == "base\nfrom b\n" {
			found = true
		}
	}
	if !found {
		t.Fatalf("log %v lists no commit with b's version", lines)
	}
}
