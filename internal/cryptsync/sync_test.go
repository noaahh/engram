package cryptsync

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// inject commits objects on top of the remote head, encrypted to the
// given members and naming digest as their set, the way a member's
// machine would.
func (tm *team) inject(t *testing.T, objs map[string][2]string, to []Member, digest string) string {
	t.Helper()
	r := &repo{dir: tm.bare, remote: "origin", branch: "main"}
	head := strings.TrimSpace(tm.head())
	entries, err := r.lsTree(head)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, e := range entries {
		files[e.path] = e.oid
	}
	rs, err := recipientsOf(to)
	if err != nil {
		t.Fatal(err)
	}
	for id, o := range objs {
		ct, err := encrypt(packEnvelope(id, o[0], digest, []byte(o[1])), rs)
		if err != nil {
			t.Fatal(err)
		}
		oids, err := r.writeBlobs([][]byte{ct})
		if err != nil {
			t.Fatal(err)
		}
		files[objectPath(id)] = oids[0]
	}
	tree, err := r.writeTree(files)
	if err != nil {
		t.Fatal(err)
	}
	commit, err := r.commitTree(tree, head)
	if err != nil {
		t.Fatal(err)
	}
	tm.rollback(commit)
	return commit
}

func members(t *testing.T, ms ...*machine) []Member {
	var out []Member
	for _, m := range ms {
		out = append(out, m.member(t))
	}
	return out
}

// A host that moves the branch back only loses commits; the next publish
// of a machine that has them puts their changes back.
func TestRemoteMovedBackIsPutBackByTheNextPublish(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	old := strings.TrimSpace(tm.head())
	alice.write("Notes/Lost.md", note("from alice"))
	alice.sync(t)
	bob.sync(t)
	tm.rollback(old)

	// bob publishes on the old head; his vault still has alice's note, and
	// a remote that moved back is not a deletion.
	bob.write("Notes/Bob.md", note("from bob"))
	res := bob.sync(t)
	if !anyContains(res.Warnings, "behind this machine's last sync") {
		t.Fatalf("no warning: %+v", res)
	}
	if got := tm.decryptHead(t, bob)["Notes/Lost.md"]; got != note("from alice") {
		t.Fatalf("the change the host dropped was not put back: %q", got)
	}
	alice.sync(t)
	sameFiles(t, alice, bob)
	if len(conflictCopies(alice.files())) != 0 {
		t.Fatalf("conflict copies:\n%s", dump(alice.files()))
	}
}

// Two machines that published on different branches of the history merge
// from their last common commit: edits and deletions on both sides count.
func TestRewrittenHistoryMergesFromTheCommonCommit(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	alice.write("Notes/Gone.md", note("to delete"))
	alice.write("Notes/Edit.md", note("v1"))
	alice.sync(t)
	bob.sync(t)
	common := strings.TrimSpace(tm.head())

	bob.remove("Notes/Gone.md")
	bob.write("Notes/Bob.md", note("bob"))
	bob.sync(t)
	tm.rollback(common)
	alice.write("Notes/Edit.md", note("v2"))
	alice.sync(t)

	res := bob.sync(t)
	if !anyContains(res.Warnings, "went different ways") {
		t.Fatalf("no warning: %+v", res)
	}
	alice.sync(t)
	sameFiles(t, alice, bob)
	f := alice.files()
	if _, ok := f["Notes/Gone.md"]; ok || f["Notes/Edit.md"] != note("v2") || f["Notes/Bob.md"] != note("bob") {
		t.Fatalf("merge from the common commit went wrong:\n%s", dump(f))
	}
	if len(conflictCopies(f)) != 0 {
		t.Fatalf("conflict copies:\n%s", dump(f))
	}
}

// A remote history that shares no commit with this machine's merges two
// ways: nothing is deleted, differing files become conflict copies, and
// files only this vault holds are published again.
func TestReplacedHistoryMergesWithoutDeleting(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	alice.write("Notes/Both.md", note("same"))
	alice.write("Notes/Differs.md", note("v1"))
	alice.sync(t)
	bob.sync(t)

	// A new history with the same members: alice's tree minus one file,
	// with one file changed, as one parentless commit.
	r := &repo{dir: tm.bare}
	tr := tm.readHead(t, alice)
	files := map[string]string{membersFile: tr.membersBlob}
	keep := map[string]string{}
	for id, e := range tr.entries {
		if e.Path == "Notes/Both.md" || e.Path == "Notes/Shared.md" {
			keep[id] = e.Blob
		}
	}
	for id, blob := range keep {
		files[objectPath(id)] = blob
	}
	rs, _ := recipientsOf(tr.members)
	nid := newID()
	ct, _ := encrypt(packEnvelope(nid, "Notes/Differs.md", setDigest(tr.members), []byte(note("v2 elsewhere"))), rs)
	oids, _ := r.writeBlobs([][]byte{ct})
	files[objectPath(nid)] = oids[0]
	tree, err := r.writeTree(files)
	if err != nil {
		t.Fatal(err)
	}
	commit, err := r.commitTree(tree, "")
	if err != nil {
		t.Fatal(err)
	}
	tm.rollback(commit)

	bob.write("Notes/BobOnly.md", note("bob"))
	res := bob.sync(t)
	if !anyContains(res.Warnings, "history was replaced") {
		t.Fatalf("no warning: %+v", res)
	}
	f := bob.files()
	if f["Notes/BobOnly.md"] != note("bob") || f["Notes/Both.md"] != note("same") {
		t.Fatalf("something was lost:\n%s", dump(f))
	}
	var v1, v2 bool
	for _, s := range f {
		v1 = v1 || s == note("v1")
		v2 = v2 || s == note("v2 elsewhere")
	}
	if !v1 || !v2 {
		t.Fatalf("both versions of the differing file should be kept: %v\n%s", res.Warnings, dump(f))
	}
	alice.sync(t)
	alice.sync(t)
	bob.sync(t)
	sameFiles(t, alice, bob)
	tm.checkEncryptedToExactly(t, alice, bob)
}

// Membership changes made at the same time merge per key against the
// merge base: both additions stay, the removal wins, and objects one side
// encrypted to the old set are encrypted again to the merged set.
func TestConcurrentMemberChangesMerge(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	carol := tm.join(alice, "carol")
	bob.sync(t)
	common := strings.TrimSpace(tm.head())

	dave := tm.newMachine("dave")
	alice.add(t, dave)
	alice.write("Notes/Alice.md", note("alice, encrypted to four"))
	alice.sync(t)
	aliceHead := strings.TrimSpace(tm.head())

	// bob works on the old head: his new note is encrypted to the old set
	// {alice, bob, carol}, and he removes carol.
	tm.rollback(common)
	bob.write("Notes/Bob.md", note("bob, encrypted to the old set"))
	bob.sync(t)
	if _, _, err := bob.c.Remove(carol.member(t).Recipient); err != nil {
		t.Fatal(err)
	}
	// The host now holds bob's side, and alice merges it.
	_ = aliceHead
	res := alice.sync(t)
	if !anyContains(res.Warnings, "went different ways") {
		t.Fatalf("no warning: %+v", res)
	}
	tm.joinExisting(dave)
	bob.sync(t)
	alice.sync(t)
	dave.sync(t)
	sameFiles(t, alice, bob, dave)
	if alice.read(t, "Notes/Bob.md") != note("bob, encrypted to the old set") || dave.read(t, "Notes/Alice.md") != note("alice, encrypted to four") {
		t.Fatalf("notes missing:\n%s", dump(dave.files()))
	}
	tm.checkEncryptedToExactly(t, alice, bob, dave)
	if _, err := carol.c.Sync(); err == nil || !strings.Contains(err.Error(), "removed") {
		t.Fatalf("carol still syncs: %v", err)
	}
	contains(t, doctor(bob), "crypt sync members (3)", "encrypted to exactly the current members")
}

// An object that is not encrypted to exactly the current members is
// encrypted again by the next sync of a machine that can read it; one
// this machine cannot read waits without blocking anything.
func TestObjectsNotEncryptedToTheCurrentSetAreRepaired(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	carol := tm.join(alice, "carol")
	bob.sync(t)
	// Encrypted to alice only: bob cannot read it yet.
	tm.inject(t, map[string][2]string{newID(): {"Notes/AliceOnly.md", note("for alice")}},
		members(t, alice), setDigest(members(t, alice)))
	bob.write("Notes/Bob.md", note("bob"))
	res := bob.sync(t)
	if _, ok := bob.files()["Notes/AliceOnly.md"]; ok {
		t.Fatal("bob decrypted an object not encrypted to him")
	}
	if !anyContains(res.Warnings, "Notes/AliceOnly.md") && !anyContains(res.Warnings, "cannot be read") {
		t.Logf("warnings: %v", res.Warnings)
	}
	if !strings.Contains(strings.Join(tm.objectPaths(t), "\n"), "o/") {
		t.Fatal("no objects")
	}
	// Still encrypted to alice, bob and a removed key: alice's doctor fix
	// repairs both.
	tm.inject(t, map[string][2]string{newID(): {"Notes/Wide.md", note("wide")}},
		members(t, alice, bob, carol), setDigest(members(t, alice, bob, carol)))
	if _, _, err := alice.c.Remove(carol.member(t).Recipient); err != nil {
		t.Fatal(err)
	}
	tm.inject(t, map[string][2]string{newID(): {"Notes/Stale.md", note("stale")}},
		members(t, alice, bob, carol), setDigest(members(t, alice, bob, carol)))
	alice.c.Pull("test")
	contains(t, doctor(alice), "not encrypted to exactly the current members")
	fix := strings.Join(alice.c.DoctorLines(true), "\n")
	contains(t, fix, "encrypted to exactly the current members")
	bob.sync(t)
	sameFiles(t, alice, bob)
	if bob.read(t, "Notes/AliceOnly.md") != note("for alice") || bob.read(t, "Notes/Stale.md") != note("stale") {
		t.Fatalf("repaired objects did not reach bob:\n%s", dump(bob.files()))
	}
	tm.checkEncryptedToExactly(t, alice, bob)
}

func (tm *team) objectPaths(t *testing.T) []string {
	return strings.Split(runGit(t, "", "--git-dir", tm.bare, "ls-tree", "-r", "--name-only", "main"), "\n")
}

// Two remote names that are one file on this file system (U+13A0 and
// U+AB70 on APFS): one is written, the other waits with a warning, and a
// local edit of the written one is never lost.
func TestCollidingRemoteNamesKeepTheLocalEdit(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	upper, lower := "C/"+string(rune(0x13A0))+".md", "C/"+string(rune(0xAB70))+".md"
	tm.inject(t, map[string][2]string{
		newID(): {upper, "upper from alice\n"},
		newID(): {lower, "lower from alice\n"},
	}, members(t, alice, bob), setDigest(members(t, alice, bob)))
	res := bob.sync(t)
	collide := bob.c.caseInsensitive() && len(conflictCopies(bob.files())) == 0 && len(bob.files()) < 3
	var seen string
	for p := range bob.files() {
		if strings.HasPrefix(p, "C/") {
			seen = p
		}
	}
	if collide && !anyContains(res.Warnings, "not synced in this vault") {
		t.Fatalf("no deferral warning for the colliding name: %v", res.Warnings)
	}
	bob.write(seen, bob.read(t, seen)+"BOB-PRECIOUS-EDIT\n")
	for range 2 {
		bob.sync(t)
	}
	alice.sync(t)
	if !strings.Contains(bob.read(t, seen), "BOB-PRECIOUS-EDIT") {
		t.Fatalf("bob's edit left his vault: %v", bob.files())
	}
	found := false
	for _, s := range tm.decryptHead(t, alice) {
		found = found || strings.Contains(s, "BOB-PRECIOUS-EDIT")
	}
	if !found {
		t.Fatal("bob's edit was not published")
	}
	if n := len(tm.decryptHead(t, alice)); n < 3 {
		t.Fatalf("an object was dropped from the remote: %d", n)
	}
}

// Content is not identity: deleting a note and creating an unrelated one
// with the same bytes is a deletion and a creation, so a teammate's edit
// of the deleted note stays under its own name.
func TestSameBytesUnderANewNameAreNotARename(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	alice.write("Meetings/2026-01-05.md", "# Agenda\n- TODO\n")
	alice.sync(t)
	bob.sync(t)
	alice.write("Meetings/2026-01-05.md", "# Agenda\n- TODO\n- alice: budget decision recorded here\n")
	alice.sync(t)
	bob.remove("Meetings/2026-01-05.md")
	bob.write("Projects/Rocket/agenda-template.md", "# Agenda\n- TODO\n")
	bob.sync(t)
	alice.sync(t)
	sameFiles(t, alice, bob)
	f := alice.files()
	if !strings.Contains(f["Meetings/2026-01-05.md"], "budget decision") || f["Projects/Rocket/agenda-template.md"] != "# Agenda\n- TODO\n" {
		t.Fatalf("the edit moved:\n%s", dump(f))
	}
}

// A file sync removes goes to the trash unless its bytes stay in the vault.
func TestRemovedFilesGoToTheTrash(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	alice.write("Notes/A.md", note("a"))
	alice.write("Notes/Dup1.md", note("dup"))
	alice.write("Notes/Dup2.md", note("dup"))
	alice.sync(t)
	bob.sync(t)
	alice.remove("Notes/A.md")
	alice.remove("Notes/Dup1.md")
	alice.sync(t)
	bob.sync(t)
	trash := filepath.Join(bob.vault, ".trash", "engram-sync")
	var got []string
	filepath.Walk(trash, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			got = append(got, filepath.Base(p))
		}
		return nil
	})
	if len(got) != 1 || got[0] != "A.md" {
		t.Fatalf("trash holds %v, want only A.md", got)
	}
}
