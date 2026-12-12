package cryptsync

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func labels(t *testing.T, m *machine) []string {
	t.Helper()
	ms, err := m.c.Members()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, x := range ms {
		out = append(out, x.Label)
	}
	slices.Sort(out)
	return out
}

func treeObjects(t *testing.T, tm *team) []string {
	return strings.Fields(gitT(t, tm.bare, "ls-tree", "-r", "--name-only", "main", "--", "o"))
}

// Removal rotates the vault key: the removed member's keys open nothing at
// the remote head afterwards, also a note another member wrote before it
// saw the removal, object names stay, and the others keep syncing without
// doing anything.
func TestRemoveLocksOutTheRemovedMember(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	a := tm.founder("a", map[string]string{"A.md": "a\n", "Notes/B.md": "b\n"})
	b := tm.join(a, "b")
	c := tm.join(a, "c")
	oldKR := c.keyring(t)
	before := treeObjects(t, tm)
	b.write(t, "ByB.md", "written by b before it saw the removal\n")
	b.write(t, "A.md", "a, edited by b before it saw the removal\n")
	if _, _, err := a.c.Remove("c"); err != nil {
		t.Fatal(err)
	}
	if got := treeObjects(t, tm); !slices.Equal(got, before) {
		t.Fatalf("object names changed: %v -> %v", before, got)
	}
	a.write(t, "After.md", "written after the removal\n")
	a.sync(t)
	b.sync(t)
	a.sync(t)
	if b.read("After.md") != "written after the removal\n" || !slices.Equal(labels(t, b), []string{"a", "b"}) {
		t.Fatal("b did not keep working")
	}
	if a.read("ByB.md") != "written by b before it saw the removal\n" || a.read("A.md") != "a, edited by b before it saw the removal\n" {
		t.Fatalf("b's changes did not reach a: %q", a.files(t))
	}
	cID := c.id(t)
	for _, p := range strings.Fields(gitT(t, tm.bare, "ls-tree", "-r", "--name-only", "main")) {
		cipher := gitBytes(t, tm.bare, "cat-file", "blob", "main:"+p)
		if _, err := decrypt(cipher, append(oldKR.identities(), cID.age)...); err == nil {
			t.Fatalf("the removed member can still read %s", p)
		}
	}
	if _, err := c.c.Sync(); !errorIs[*NotMemberError](err) {
		t.Fatalf("removed machine syncs: %v", err)
	}
	if _, _, err := a.c.Remove("a"); err == nil || !strings.Contains(err.Error(), "own key") {
		t.Fatalf("self removal: %v", err)
	}
	if _, _, err := a.c.Remove("nobody"); err == nil {
		t.Fatal("removed an unknown member")
	}
}

// Two members adding different people touch different files and both
// additions survive.
func TestConcurrentAddsBothSurvive(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	a := tm.founder("a", map[string]string{"A.md": "a\n"})
	b := tm.join(a, "b")
	c, d := tm.newMachine("c"), tm.newMachine("d")
	b.c.Hook = func(step string) error {
		if step == "push" {
			b.c.Hook = nil
			if _, _, err := a.c.Add(c.id(t).Recipient(), "c"); err != nil {
				t.Error(err)
			}
		}
		return nil
	}
	if _, _, err := b.c.Add(d.id(t).Recipient(), "d"); err != nil {
		t.Fatal(err)
	}
	for _, m := range []*machine{c, d} {
		if _, _, err := m.c.Join(tm.bare, false); err != nil {
			t.Fatal(err)
		}
	}
	a.sync(t)
	if got := labels(t, a); !slices.Equal(got, []string{"a", "b", "c", "d"}) {
		t.Fatalf("members: %v", got)
	}
	if c.read("A.md") != "a\n" || d.read("A.md") != "a\n" {
		t.Fatal("new members cannot read the vault")
	}
}

// An add made while another member removes someone ends with the new
// member holding the new key and the removed one gone; a note written
// under the old key meanwhile is re-encrypted to the new one by the merge.
func TestAddAndNoteConcurrentWithRemove(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	a := tm.founder("a", map[string]string{"A.md": "a\n"})
	b := tm.join(a, "b")
	d := tm.join(a, "d")
	c := tm.newMachine("c")
	oldKR := d.keyring(t)
	b.write(t, "FromB.md", "written under the old key\n")
	b.c.Hook = func(step string) error {
		if step == "push" {
			b.c.Hook = nil
			if _, _, err := a.c.Remove("d"); err != nil {
				t.Error(err)
			}
		}
		return nil
	}
	if _, _, err := b.c.Add(c.id(t).Recipient(), "c"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.c.Join(tm.bare, false); err != nil {
		t.Fatal(err)
	}
	a.sync(t)
	for _, m := range []*machine{a, b, c} {
		if got := labels(t, m); !slices.Equal(got, []string{"a", "b", "c"}) {
			t.Fatalf("%s members: %v", m.name, got)
		}
		if m.read("FromB.md") != "written under the old key\n" {
			t.Fatalf("%s cannot read the note written under the old key", m.name)
		}
	}
	if kr := c.keyring(t); kr.newest().String() != a.keyring(t).newest().String() {
		t.Fatal("the member added during the removal does not hold the new key")
	}
	obj := a.keyring(t).objectPath("FromB.md")
	if _, err := decrypt(gitBytes(t, tm.bare, "cat-file", "blob", "main:"+obj), oldKR.identities()...); err == nil {
		t.Fatal("the note written under the old key is still readable with it at the remote head")
	}
	b.sync(t)
	c.sync(t)
	if c.read("FromB.md") != "written under the old key\n" {
		t.Fatal("reencrypted note unreadable")
	}
}

// Two members removing two others at the same time: neither removed member
// can read what is committed afterwards, because the joined keyring is
// rotated once more.
func TestConcurrentRemovesRotateAgain(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	a := tm.founder("a", map[string]string{"A.md": "a\n"})
	b := tm.join(a, "b")
	d := tm.join(a, "d")
	e := tm.join(a, "e")
	b.sync(t)
	b.c.Hook = func(step string) error {
		if step == "push" {
			b.c.Hook = nil
			if _, _, err := a.c.Remove("d"); err != nil {
				t.Error(err)
			}
		}
		return nil
	}
	if _, _, err := b.c.Remove("e"); err != nil {
		t.Fatal(err)
	}
	a.sync(t)
	b.sync(t)
	if got := labels(t, a); !slices.Equal(got, []string{"a", "b"}) {
		t.Fatalf("members: %v", got)
	}
	kr := a.keyring(t)
	if needsRotation(kr) || len(kr.keys) != 4 {
		t.Fatalf("keyring after concurrent removes: %d keys, newest gen %d", len(kr.keys), kr.keys[0].gen)
	}
	a.write(t, "Later.md", "later\n")
	a.sync(t)
	b.sync(t)
	cipher := gitBytes(t, tm.bare, "cat-file", "blob", "main:"+kr.objectPath("Later.md"))
	for _, k := range kr.keys[1:] {
		if _, err := decrypt(cipher, k.id); err == nil {
			t.Fatal("a note written after both removals opens with an older vault key")
		}
	}
	for _, m := range []*machine{d, e} {
		if _, err := m.c.Sync(); !errorIs[*NotMemberError](err) {
			t.Fatalf("%s still syncs: %v", m.name, err)
		}
	}
	if b.read("Later.md") != "later\n" {
		t.Fatal("b lost access")
	}
}

// A machine with no keyring copy gets one message naming the add command.
func TestJoinWithoutKeyringCopyNamesTheAddCommand(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	tm.founder("a", map[string]string{"A.md": "a\n"})
	x := tm.newMachine("x")
	_, _, err := x.c.Join(tm.bare, false)
	if !errorIs[*NotMemberError](err) || !strings.Contains(err.Error(), "engram crypt add "+x.id(t).Recipient()+" x") {
		t.Fatalf("join of a stranger: %v", err)
	}
	if exists(x.c.dir) {
		t.Fatal("a failed join left the repository behind")
	}
}

// Joining a vault that holds files needs the flag; a file on both sides
// with different text keeps both, never overwriting.
func TestJoinIntoANonEmptyVault(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	a := tm.founder("a", map[string]string{"Shared.md": "shared\n", "Same.md": "same\n"})
	b := tm.newMachine("b")
	b.write(t, "Shared.md", "b's own\n")
	b.write(t, "Same.md", "same\n")
	b.write(t, "Mine.md", "mine\n")
	if _, _, err := a.c.Add(b.id(t).Recipient(), "b"); err != nil {
		t.Fatal(err)
	}
	existing, _, err := b.c.Join(tm.bare, false)
	if err != ErrNonEmptyVault || !slices.Equal(existing, []string{"Mine.md", "Same.md", "Shared.md"}) || exists(b.c.dir) {
		t.Fatalf("join without the flag: %v %v", existing, err)
	}
	if _, _, err := b.c.Join(tm.bare, true); err != nil {
		t.Fatal(err)
	}
	a.sync(t)
	for _, m := range []*machine{a, b} {
		f := m.files(t)
		if f["Mine.md"] != "mine\n" || f["Same.md"] != "same\n" || len(conflictCopies(f, "Same.md")) != 0 {
			t.Fatalf("%s: %v", m.name, f)
		}
		texts := append(conflictCopies(f, "Shared.md"), f["Shared.md"])
		slices.Sort(texts)
		if !slices.Equal(texts, []string{"b's own\n", "shared\n"}) {
			t.Fatalf("%s: %v", m.name, f)
		}
	}
}

// A member removed and added back with the same key syncs again, and the
// writes it made meanwhile go out. A machine whose repository already
// merged its own removal (as earlier versions did) recovers too.
func TestReaddedMemberSyncsAgain(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	a := tm.founder("a", map[string]string{"A.md": "a\n"})
	b := tm.join(a, "b")
	tm.join(a, "c")
	id := b.id(t)
	for round, merged := range []bool{false, true} {
		note := fmt.Sprintf("B%d.md", round)
		b.write(t, note, "written by b while removed\n")
		if _, _, err := a.c.Remove("b"); err != nil {
			t.Fatal(err)
		}
		if _, err := b.c.Sync(); !errorIs[*NotMemberError](err) || !strings.Contains(err.Error(), "was removed") {
			t.Fatalf("round %d: sync after removal: %v", round, err)
		}
		if merged {
			gitT(t, b.c.Dir(), "merge", "-q", "--no-edit", "origin/main")
		}
		if _, _, err := a.c.Add(id.Recipient(), id.Label); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			if _, err := b.c.Sync(); err != nil {
				t.Fatalf("round %d: sync after re-add: %v", round, err)
			}
		}
		a.sync(t)
		if a.read(note) != "written by b while removed\n" || !slices.Equal(labels(t, a), []string{"a", "b", "c"}) {
			t.Fatalf("round %d: a has %q, members %v", round, a.files(t), labels(t, a))
		}
	}
}

// A re-encryption is no edit: a note edited or deleted on one machine while
// another removes a member keeps the edit or stays deleted, with no
// conflict copy, also when the remover's push is rejected, and everything
// at the remote head ends under the newest key.
func TestRotationIsNoEdit(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	a := tm.founder("a", map[string]string{"N.md": "old\n", "M.md": "old m\n", "Gone.md": "gone\n", "Race.md": "old r\n"})
	b := tm.join(a, "b")
	c := tm.join(a, "c")
	oldKR := c.keyring(t)
	b.write(t, "N.md", "old\nedit by b\n")
	removeFile(t, b, "Gone.md")
	a.write(t, "M.md", "old m\nedit by a\n")
	a.c.Hook = func(step string) error {
		if step == "push" {
			a.c.Hook = nil
			b.write(t, "Race.md", "old r\nedit by b during the removal\n")
			b.sync(t)
		}
		return nil
	}
	if _, _, err := a.c.Remove("c"); err != nil {
		t.Fatal(err)
	}
	b.sync(t)
	a.sync(t)
	want := map[string]string{"N.md": "old\nedit by b\n", "M.md": "old m\nedit by a\n", "Race.md": "old r\nedit by b during the removal\n"}
	for _, m := range []*machine{a, b} {
		sameFiles(t, m.name, want, m.files(t))
	}
	newest := a.keyring(t).newest()
	for _, p := range treeObjects(t, tm) {
		cipher := gitBytes(t, tm.bare, "cat-file", "blob", "main:"+p)
		if _, err := decrypt(cipher, oldKR.identities()...); err == nil || !opens(cipher, newest) {
			t.Fatalf("%s at the remote head is not under the newest key only", p)
		}
	}
}
