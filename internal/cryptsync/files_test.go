package cryptsync

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/noaahh/engram/internal/config"
)

func TestLongNameConflictCopyIsShortened(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	name := "Notes/" + strings.Repeat("ü", 118) + ".md" // 236 bytes before the suffix
	alice.write(name, note("v0"))
	alice.sync(t)
	bob.sync(t)
	alice.write(name, note("alice edit"))
	alice.sync(t)
	bob.write(name, note("bob edit"))
	bob.write("Notes/Unrelated.md", note("bob's other work"))
	res, err := bob.c.Sync()
	if err != nil || len(res.Conflicts) != 1 {
		t.Fatalf("%v %+v", err, res)
	}
	cp := res.Conflicts[0].ConflictCopy
	if len(filepath.Base(cp)) > 255 || CheckPath(cp) != nil || bob.read(t, cp) != note("bob edit") {
		t.Fatalf("conflict copy %q (%d bytes)", cp, len(filepath.Base(cp)))
	}
	alice.sync(t)
	sameFiles(t, alice, bob)
	if alice.read(t, "Notes/Unrelated.md") != note("bob's other work") {
		t.Fatal("bob's other note did not sync")
	}
}

func TestFileVersusFolderConverges(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	alice.write("Ideas", "a file without extension\n")
	alice.sync(t)
	bob.write("Ideas/first.md", note("bob's idea"))
	bob.write("Notes/Other.md", note("bob's other work"))
	res, err := bob.c.Sync()
	if err != nil || !anyContains(res.Warnings, "a file on one machine and a folder on another") {
		t.Fatalf("%v %+v", err, res)
	}
	for range 2 {
		alice.sync(t)
		bob.sync(t)
	}
	sameFiles(t, alice, bob)
	files := alice.files()
	if files["Ideas/first.md"] != note("bob's idea") || files["Ideas.conflict-file"] != "a file without extension\n" {
		t.Fatal(dump(files))
	}
	if alice.pending(t) != 0 || bob.pending(t) != 0 {
		t.Fatal("pending changes left")
	}
}

func TestFileReplacedByFolderConvergesWithEdit(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice := tm.founder("alice", map[string]string{"Ideas": "one\n"})
	bob := tm.join(alice, "bob")
	alice.sync(t)
	bob.sync(t)
	bob.remove("Ideas")
	bob.write("Ideas/first.md", "folder note\n")
	alice.write("Ideas", "one\ntwo\n")
	alice.sync(t)
	for range 2 {
		bob.sync(t)
		alice.sync(t)
	}
	res, err := bob.c.Sync()
	if err != nil || len(res.Warnings) != 0 {
		t.Fatalf("bob still warns: %v %v", err, res.Warnings)
	}
	want := map[string]string{"Ideas.conflict-file": "one\ntwo\n", "Ideas/first.md": "folder note\n"}
	for _, got := range []map[string]string{alice.files(), bob.files(), tm.decryptHead(t, alice)} {
		if !mapsEqual(got, want) {
			t.Fatalf("expected %v, got %v", want, got)
		}
	}
}

// Names that HFS+ or NTFS would resolve to a dot folder or to .git are
// refused; invisible characters inside a name stay allowed.
func TestLookalikeDotNamesAreRefused(t *testing.T) {
	t.Parallel()
	for _, p := range []string{
		"\u200c.git/hooks/post-checkout", "\u200d.obsidian/x.css", "\ufeff.engram-crypt/planted",
		"Notes/\u206a.trash/x.md", "\u202e.git", "GIT~1/config", "git~12/x", "\u200c\u200d", "Notes/ ./x.md",
		".git/config", ".engram-crypt/x", "../outside.md", "Notes/../../x.md", "/etc/passwd", "Notes/.obsidian/x",
	} {
		if err := CheckPath(p); err == nil {
			t.Errorf("%q accepted", p)
		}
	}
	for _, p := range []string{"Notes/می\u200cخواهم.md", "Notes/Résumé.md", "Notes/日本語.md", "Notes/git~ideas.md", "Notes/v1.0.md", "AGENTS.md", "agents.md"} {
		if err := CheckPath(p); err != nil {
			t.Errorf("%q refused: %v", p, err)
		}
	}
}

// Remote objects whose path would leave the vault, enter a dot folder or
// pass the length limits are never written. They stay in the tree, wait
// with a warning, and do not stop the sync.
func TestRemotePathsNeverLeaveTheVault(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	os.MkdirAll(filepath.Join(bob.vault, ".git", "hooks"), 0o755)
	seg := strings.Repeat("d", 250)
	bad := []string{
		".git/hooks/post-checkout", "\u200c.git/hooks/post-checkout", ".engram-crypt/planted", "\u200c.obsidian/snippets/x.css",
		"../outside.md", "Notes/../../escape.md", "Q/" + seg + "/" + seg + "/" + seg + ".md",
	}
	objs := map[string][2]string{}
	for _, p := range bad {
		objs[newID()] = [2]string{p, "#!/bin/sh\necho pwned\n"}
	}
	objs[newID()] = [2]string{"Notes/Good.md", "good\n"}
	tm.inject(t, objs, members(t, alice, bob), setDigest(members(t, alice, bob)))
	bob.write("Notes/BobWork.md", "bob\n")
	res := bob.sync(t)
	if bob.read(t, "Notes/Good.md") != "good\n" {
		t.Fatal("the good object did not arrive")
	}
	for _, p := range []string{".git/hooks/post-checkout", ".engram-crypt/planted", ".obsidian/snippets/x.css"} {
		if _, err := os.Lstat(filepath.Join(bob.vault, p)); err == nil {
			t.Errorf("%s was written", p)
		}
	}
	for _, p := range []string{filepath.Join(tm.tmp, "outside.md"), filepath.Join(tm.tmp, "escape.md"), filepath.Join(filepath.Dir(bob.vault), "outside.md")} {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("%s was written", p)
		}
	}
	if !anyContains(res.Warnings, "unreadable object") {
		t.Fatalf("no warning about the refused objects: %v", res.Warnings)
	}
	alice.sync(t)
	if alice.read(t, "Notes/BobWork.md") != "bob\n" {
		t.Fatal("bob's work did not publish")
	}
	if n := len(tm.readHead(t, alice).unusable); n != len(bad) {
		t.Fatalf("the refused objects should stay on the remote as they are: %d", n)
	}
}

// A note a crash left aside is put back by the next sync and never
// published as deleted.
func TestNoteLeftAsideByACrashIsPutBack(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	aside := filepath.Join(bob.vault, ".trash", "engram-sync", ".aside", "123-abcdef01", "Notes", "Shared.md")
	os.MkdirAll(filepath.Dir(aside), 0o700)
	if err := os.Rename(filepath.Join(bob.vault, "Notes", "Shared.md"), aside); err != nil {
		t.Fatal(err)
	}
	res := bob.sync(t)
	if !anyContains(res.Warnings, "put Notes/Shared.md back") {
		t.Fatalf("%+v", res)
	}
	alice.sync(t)
	if alice.read(t, "Notes/Shared.md") != note("shared") {
		t.Fatal("the note was published as deleted")
	}
}

func TestSymlinkedIdentityIsRefused(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	p := filepath.Join(dir, "id")
	if _, err := GenerateIdentity(p, "x"); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	os.Symlink(p, link)
	if _, err := LoadIdentity(link); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("a symlinked identity was accepted: %v", err)
	}
}

func TestRenameFallbackNeverReplacesAFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	from, to := filepath.Join(dir, "new"), filepath.Join(dir, "target")
	os.WriteFile(from, []byte("synced"), 0o644)
	os.WriteFile(to, []byte("saved by hand"), 0o644)
	if err := renameNoReplace(from, to); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("the rename onto an existing file did not fail as existing: %v", err)
	}
	if b, _ := os.ReadFile(to); string(b) != "saved by hand" {
		t.Fatalf("target holds %q", b)
	}
	os.Remove(to)
	if err := renameNoReplace(from, to); err != nil {
		t.Fatal(err)
	}
}

// withoutLinks stands in for a file system without hard links and, with
// noRename, without exclusive rename either, such as exFAT, until the test
// ends. Tests that call it do not run in parallel with others.
func withoutLinks(t *testing.T, noRename bool) {
	link, rename := hardLink, renameExcl
	t.Cleanup(func() { hardLink, renameExcl = link, rename })
	hardLink = func(from, to string) error {
		return &os.LinkError{Op: "link", Old: from, New: to, Err: syscall.EPERM}
	}
	if noRename {
		renameExcl = func(from, to string) error {
			return &os.LinkError{Op: "rename", Old: from, New: to, Err: syscall.EINVAL}
		}
	}
}

// Without hard links a file is put in place by an exclusive rename
// (renameat2 with RENAME_NOREPLACE on Linux, renamex_np on macOS), and
// without that by an exclusive create, copy and fsync. Neither replaces a
// file that is there.
func TestPutInPlaceFallbacks(t *testing.T) {
	for _, noRename := range []bool{false, true} {
		t.Run(fmt.Sprintf("no-rename-%v", noRename), func(t *testing.T) {
			withoutLinks(t, noRename)
			dir := t.TempDir()
			src, dst := filepath.Join(dir, "src"), filepath.Join(dir, "dst")
			os.WriteFile(src, []byte("synced\n"), 0o600)
			os.WriteFile(dst, []byte("saved by hand\n"), 0o644)
			if err := putInPlace(src, dst); !errors.Is(err, fs.ErrExist) {
				t.Fatalf("put onto an existing file: %v", err)
			}
			if b, _ := os.ReadFile(dst); string(b) != "saved by hand\n" {
				t.Fatalf("the existing file holds %q", b)
			}
			os.Remove(dst)
			if err := putInPlace(src, dst); err != nil {
				t.Fatal(err)
			}
			if b, _ := os.ReadFile(dst); string(b) != "synced\n" {
				t.Fatalf("the file put in place holds %q", b)
			}
			if st, _ := os.Stat(dst); st.Mode().Perm() != 0o600 {
				t.Fatalf("mode %v", st.Mode().Perm())
			}
			if fileExists(src) == !noRename {
				t.Fatalf("source left behind: %v", fileExists(src))
			}
		})
	}
}

// Two machines sync edits, conflicts and deletions through a vault on a
// file system without hard links or exclusive rename.
func TestSyncWithoutHardLinksOrExclusiveRename(t *testing.T) {
	for _, noRename := range []bool{false, true} {
		t.Run(fmt.Sprintf("no-rename-%v", noRename), func(t *testing.T) {
			withoutLinks(t, noRename)
			tm := newTeam(t)
			alice, bob := tm.pair()
			alice.write("Notes/A.md", note("a"))
			alice.write("Notes/B.md", note("b"))
			alice.sync(t)
			bob.sync(t)
			alice.write("Notes/A.md", note("a\nalice"))
			alice.remove("Notes/B.md")
			alice.write("Notes/Shared.md", note("shared\nalice"))
			alice.sync(t)
			bob.write("Notes/Shared.md", note("shared\nbob"))
			res := bob.sync(t)
			if len(res.Conflicts) != 1 {
				t.Fatalf("%+v", res)
			}
			alice.sync(t)
			sameFiles(t, alice, bob)
			got := bob.files()
			if got["Notes/A.md"] != note("a\nalice") || got["Notes/Shared.md"] != note("shared\nalice") ||
				got[res.Conflicts[0].ConflictCopy] != note("shared\nbob") || got["Notes/B.md"] != "" {
				t.Fatal(dump(got))
			}
			if entries, _ := os.ReadDir(asideRoot(bob.vault)); len(entries) != 0 {
				t.Fatal("files left aside")
			}
		})
	}
}

// A case-only rename that the file system leaves undone (ext4 with
// casefold keeps the old name when both names are one file) goes through
// the aside folder and leaves nothing there.
func TestRespellThroughAside(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	a := &applier{root: root}
	os.MkdirAll(filepath.Join(root, "Notes"), 0o755)
	os.WriteFile(filepath.Join(root, "Notes", "Name.md"), []byte("text\n"), 0o644)
	if err := a.respell("Notes/Name.md", a.abs("Notes/name.md")); err != nil {
		t.Fatal(err)
	}
	if !hasName(a.abs("Notes/name.md")) || hasName(a.abs("Notes/Name.md")) {
		t.Fatal("the name was not changed")
	}
	if b, _ := os.ReadFile(a.abs("Notes/name.md")); string(b) != "text\n" {
		t.Fatalf("the file holds %q", b)
	}
	if entries, _ := os.ReadDir(asideRoot(root)); len(entries) != 0 {
		t.Fatal("files left aside")
	}
	// A name taken meanwhile is never replaced: the file goes back.
	os.WriteFile(a.abs("Notes/Other.md"), []byte("other\n"), 0o644)
	os.WriteFile(a.abs("Notes/other.md"), []byte("saved by hand\n"), 0o644)
	if caseInsensitive(root) {
		return
	}
	if err := a.respell("Notes/Other.md", a.abs("Notes/other.md")); err == nil {
		t.Fatal("respell replaced a file")
	}
	if b, _ := os.ReadFile(a.abs("Notes/other.md")); string(b) != "saved by hand\n" {
		t.Fatalf("the file there holds %q", b)
	}
	if b, _ := os.ReadFile(a.abs("Notes/Other.md")); string(b) != "other\n" {
		t.Fatalf("the file was not put back: %q", b)
	}
}

// fsyncFile is a plain fsync; it works on files and on folders, which
// fsyncDir hands it.
func TestFsyncFilesAndFolders(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	os.WriteFile(p, []byte("x"), 0o644)
	for _, name := range []string{p, dir} {
		f, err := os.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := fsyncFile(f); err != nil {
			t.Fatalf("fsync %s: %v", name, err)
		}
		f.Close()
	}
}

// The members file is padded, so its size does not give away the length of
// the labels; the number of members shows anyway, in the age stanzas.
func TestMembersFileIsPadded(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	a, _ := GenerateIdentity(filepath.Join(dir, "a"), "a")
	b, _ := GenerateIdentity(filepath.Join(dir, "b"), "b")
	c, _ := GenerateIdentity(filepath.Join(dir, "c"), "a-much-longer-label-for-this-member")
	short := packMembers([]Member{a.Member(), b.Member()})
	long := packMembers([]Member{a.Member(), c.Member()})
	if len(short) != len(long) || len(short) != paddedLength(len(short)) {
		t.Fatalf("members files of %d and %d bytes", len(short), len(long))
	}
	ms, err := unpackMembers(long)
	if err != nil || len(ms) != 2 {
		t.Fatalf("%v %v", ms, err)
	}
}

// A stray ENGRAM_CRYPT_DIR does not break a server that does not use
// encrypted sync; with encrypted sync on, it is checked.
func TestCryptDirIsCheckedOnlyForEncryptedSync(t *testing.T) {
	t.Parallel()
	vault := t.TempDir()
	env := map[string]string{"ENGRAM_VAULT": vault, "ENGRAM_CRYPT_DIR": filepath.Join(vault, "visible")}
	if _, err := config.Load(config.FromMap(env), config.Overrides{}); err != nil {
		t.Fatalf("plain server refused: %v", err)
	}
	env["ENGRAM_CRYPT_SYNC"] = "1"
	if _, err := config.Load(config.FromMap(env), config.Overrides{}); err == nil {
		t.Fatal("encrypted sync accepted a visible encrypted repository")
	}
}

// A local file the scan cannot read is deferred, never a reason to stop:
// the rest syncs, and once it is readable both versions are kept.
func TestUnscannedLocalFileIsDeferred(t *testing.T) {
	t.Parallel()
	if os.Getuid() == 0 {
		t.Skip("permission checks require non-root")
	}
	tm := newTeam(t)
	alice, bob := tm.pair()
	p := filepath.Join(bob.vault, "Secret.md")
	if err := os.WriteFile(p, []byte("local secret\n"), 0o000); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(p, 0o644)
	alice.write("Secret.md", "alice's note\n")
	alice.write("Other.md", "other\n")
	alice.sync(t)

	bob.write("BobNew.md", "bob's work\n")
	res := bob.sync(t)
	if !anyContains(res.Warnings, "not synced in this vault: Secret.md") {
		t.Fatalf("expected deferral warning for Secret.md, got: %v", res.Warnings)
	}
	if bob.read(t, "Other.md") != "other\n" || !res.Pushed {
		t.Fatalf("the rest did not sync: %+v", res)
	}
	alice.sync(t)
	if alice.read(t, "BobNew.md") != "bob's work\n" || alice.read(t, "Secret.md") != "alice's note\n" {
		t.Fatal("alice's vault is wrong")
	}
	os.Chmod(p, 0o644)
	bob.sync(t)
	if bob.read(t, "Secret.md") != "alice's note\n" || len(conflictCopies(bob.files())) != 1 {
		t.Fatalf("expected alice's version and bob's as a conflict copy: %v", bob.files())
	}
}

// Files with the same bytes are never confused with each other.
func TestDuplicateContentNeverMovesTheWrongFile(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice := tm.founder("alice", map[string]string{"Notes/A.md": "same\n"})
	bob := tm.join(alice, "bob")
	alice.sync(t)
	bob.sync(t)
	alice.rename("Notes/A.md", "Notes/Z.md")
	alice.sync(t)
	alice.write("Notes/Z.md", "same\nalice edit\n")
	alice.sync(t)
	bob.rename("Notes/A.md", "Archive/a.md")
	bob.write("Archive/B.md", "same\n")
	bob.sync(t)
	alice.sync(t)
	sameFiles(t, alice, bob)
	bf := bob.files()
	if bf["Archive/B.md"] != "same\n" || bf["Archive/a.md"] != "same\n" || bf["Notes/Z.md"] != "same\nalice edit\n" {
		t.Fatalf("%v", bf)
	}
}

func TestEmptyFilesAreNeverPairedAsARename(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice := tm.founder("alice", map[string]string{"Notes/Old.md": "", "Notes/Keep.md": "keep\n"})
	bob := tm.join(alice, "bob")
	alice.sync(t)
	bob.sync(t)
	bob.rename("Notes/Old.md", "Archive/Moved.md")
	bob.sync(t)
	alice.remove("Notes/Old.md")
	alice.write("Notes/Mine.md", "")
	alice.sync(t)
	bob.sync(t)
	if _, ok := alice.files()["Notes/Mine.md"]; !ok {
		t.Fatalf("alice's new empty note was moved away: %v", alice.files())
	}
	sameFiles(t, alice, bob)
}

// A first sync into a vault with many files that cannot be written stops
// at the bound, keeps what it wrote, and finishes once the cause is gone.
func TestLargeFirstSyncResumes(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	files := map[string]string{}
	for i := range 40 {
		files[fmt.Sprintf("Big/N%02d.md", i)] = note(fmt.Sprint(i))
		files[fmt.Sprintf("Small/S%02d.md", i)] = note(fmt.Sprint(i))
	}
	alice := tm.founder("alice", files)
	bob := tm.newMachine("bob")
	alice.add(t, bob)
	// Big/ is an unreadable folder on bob's side: nothing can be written in it.
	os.MkdirAll(filepath.Join(bob.vault, "Big"), 0o755)
	os.Chmod(filepath.Join(bob.vault, "Big"), 0o500)
	defer os.Chmod(filepath.Join(bob.vault, "Big"), 0o755)
	bob.c.maxDeferred = 10
	_, _, err := bob.c.Join(tm.bare, true)
	if err == nil || !strings.Contains(err.Error(), "continues where it stopped") {
		t.Fatalf("expected the bound: %v", err)
	}
	if n := len(bob.files()); n != 40 {
		t.Fatalf("the writable files were not all written: %d", n)
	}
	os.Chmod(filepath.Join(bob.vault, "Big"), 0o755)
	bob.sync(t)
	alice.sync(t)
	sameFiles(t, alice, bob)
	if len(conflictCopies(bob.files())) != 0 {
		t.Fatalf("conflict copies after resuming:\n%s", dump(bob.files()))
	}
}
