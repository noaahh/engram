package cryptsync

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/text/unicode/norm"
)

// A missing, loose or foreign identity stops the sync with one message
// and never falls back to plaintext.
func TestIdentityProblemsStopTheSync(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	a := tm.founder("a", map[string]string{"A.md": "a\n"})
	a.write(t, "B.md", "b\n")
	head := gitT(t, tm.bare, "rev-parse", "main")

	os.Chmod(a.idPath, 0o644)
	if _, err := a.c.Sync(); !errorIs[*KeyError](err) || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("loose permissions: %v", err)
	}
	os.Chmod(a.idPath, 0o600)
	saved, _ := os.ReadFile(a.idPath)
	os.Remove(a.idPath)
	if _, err := a.c.Sync(); !errorIs[*KeyError](err) || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("missing identity: %v", err)
	}
	os.WriteFile(a.idPath, []byte("not a key\n"), 0o600)
	if _, err := a.c.Sync(); !errorIs[*KeyError](err) {
		t.Fatalf("garbage identity: %v", err)
	}
	os.Remove(a.idPath)
	if _, err := GenerateIdentity(a.idPath, "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.c.Sync(); !errorIs[*NotMemberError](err) {
		t.Fatalf("another key: %v", err)
	}
	if gitT(t, tm.bare, "rev-parse", "main") != head {
		t.Fatal("something was pushed without a usable key")
	}
	os.Remove(a.idPath)
	os.WriteFile(a.idPath, saved, 0o600)
	a.sync(t)
	if gitT(t, tm.bare, "rev-parse", "main") == head {
		t.Fatal("the waiting write did not go out once the key was back")
	}
}

// An unreachable remote keeps writes in the vault; they go out later.
func TestUnreachableRemoteKeepsWritesForLater(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	a := tm.founder("a", map[string]string{"A.md": "a\n"})
	b := tm.join(a, "b")
	moved := tm.bare + ".away"
	os.Rename(tm.bare, moved)
	a.write(t, "A.md", "offline edit\n")
	if _, err := a.c.Sync(); !errorIs[*UnreachableError](err) {
		t.Fatalf("unreachable: %v", err)
	}
	os.Rename(moved, tm.bare)
	a.sync(t)
	b.sync(t)
	if b.read("A.md") != "offline edit\n" {
		t.Fatal("the offline edit did not arrive")
	}
}

// A push rejected because another machine pushed first merges and retries.
func TestRejectedPushRetries(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	a := tm.founder("a", map[string]string{"A.md": "a\n"})
	b := tm.join(a, "b")
	pushes := 0
	a.c.Hook = func(step string) error {
		if step == "push" {
			pushes++
			if pushes == 1 {
				b.write(t, "B.md", "b\n")
				b.sync(t)
			}
		}
		return nil
	}
	a.write(t, "A.md", "a2\n")
	if res := a.sync(t); !res.Pushed || pushes != 2 || a.read("B.md") != "b\n" {
		t.Fatalf("pushed %v after %d attempts", res.Pushed, pushes)
	}
	b.sync(t)
	if b.read("A.md") != "a2\n" {
		t.Fatal("a's edit did not arrive")
	}
}

// A merge in the encrypted repository that engram did not start stops the
// sync; one engram left behind is aborted and the sync converges.
func TestForeignMergeStopsAndOwnMergeRecovers(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	a := tm.founder("a", map[string]string{"N.md": "base\n"})
	b := tm.join(a, "b")
	a.write(t, "N.md", "a\n")
	a.sync(t)
	b.write(t, "N.md", "b\n")
	b.c.Hook = func(step string) error {
		if step == "resolved" {
			return errStop
		}
		return nil
	}
	if _, err := b.c.Sync(); err != errStop {
		t.Fatal(err)
	}
	b.c.Hook = nil
	os.Rename(b.c.markerPath(), b.c.markerPath()+".x")
	if _, err := b.c.Sync(); err == nil || !strings.Contains(err.Error(), "did not start") {
		t.Fatalf("foreign merge: %v", err)
	}
	os.Rename(b.c.markerPath()+".x", b.c.markerPath())
	b.sync(t)
	a.sync(t)
	for _, m := range []*machine{a, b} {
		f := m.files(t)
		texts := append(conflictCopies(f, "N.md"), f["N.md"])
		if f["N.md"] != "a\n" || !strings.Contains(strings.Join(texts, ""), "b\n") {
			t.Fatalf("%s: %v", m.name, f)
		}
	}
}

// A real process exit between each pair of steps, followed by a normal
// sync, converges without losing text.
func TestKillBetweenStepsConverges(t *testing.T) {
	t.Parallel()
	for _, step := range []string{"mirror-out", "resolved", "merge", "mirror-in", "push"} {
		t.Run(step, func(t *testing.T) {
			t.Parallel()
			tm := newTeam(t)
			a := tm.founder("a", map[string]string{"Both.md": "base\n", "Gone.md": "gone\n", "Keep.md": "keep\n"})
			b := tm.join(a, "b")
			a.write(t, "Both.md", "a's text\n")
			a.write(t, "FromA.md", "from a\n")
			removeFile(t, a, "Gone.md")
			a.sync(t)
			b.write(t, "Both.md", "b's text\n")
			b.write(t, "FromB.md", "from b\n")
			b.write(t, "Keep.md", "keep edited\n")
			cmd := exec.Command(os.Args[0], "-test.run=^$")
			cmd.Env = append(os.Environ(), "ENGRAM_TEST_CRASH_AT="+step, "ENGRAM_TEST_VAULT="+b.vault, "ENGRAM_TEST_IDENTITY="+b.idPath)
			out, err := cmd.CombinedOutput()
			if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 3 {
				t.Fatalf("child did not stop at %s: %v %s", step, err, out)
			}
			b.sync(t)
			a.sync(t)
			b.sync(t)
			sameFiles(t, "a and b", a.files(t), b.files(t))
			f := a.files(t)
			all := strings.Join(append(conflictCopies(f, "Both.md"), f["Both.md"]), "")
			if !strings.Contains(all, "a's text") || !strings.Contains(all, "b's text") || f["FromA.md"] != "from a\n" ||
				f["FromB.md"] != "from b\n" || f["Keep.md"] != "keep edited\n" || f["Gone.md"] != "" {
				t.Fatalf("after a kill at %s: %v", step, f)
			}
			sameFiles(t, "remote", f, tm.remoteFiles(t, a.keyring(t)))
		})
	}
}

// Two remote notes that are one file here: the first is written, the other
// is skipped with a warning doctor repeats, and no deletion goes out.
func TestCollidingRemoteNames(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	a := tm.founder("a", map[string]string{"x.md": "x\n"})
	b := tm.join(a, "b")
	// Inject what a case-sensitive machine would publish.
	injectObject(t, a, "Note.md", "upper\n", "")
	injectObject(t, a, "note.md", "lower\n", "")
	res := b.sync(t)
	b.sync(t)
	objects := gitT(t, tm.bare, "ls-tree", "-r", "--name-only", "main", "--", "o")
	kr := a.keyring(t)
	if !strings.Contains(objects, kr.objectPath("Note.md")) || !strings.Contains(objects, kr.objectPath("note.md")) {
		t.Fatal("a deletion was published for a skipped note")
	}
	if !caseInsensitive(t, b.vault) {
		if b.read("Note.md") != "upper\n" || b.read("note.md") != "lower\n" {
			t.Fatal("a case-sensitive file system should hold both")
		}
		return
	}
	// Which one is first follows the object names; the other waits.
	skipped := map[string]string{"upper\n": "not written: note.md", "lower\n": "not written: Note.md"}[b.read("Note.md")]
	if skipped == "" || !strings.Contains(strings.Join(res.Warnings, "\n"), skipped) || len(b.files(t)) != 2 {
		t.Fatalf("collision: %q %v", b.read("Note.md"), res.Warnings)
	}
	if lines := strings.Join(b.c.DoctorLines(false), "\n"); !strings.Contains(lines, skipped) {
		t.Fatalf("doctor does not repeat the collision:\n%s", lines)
	}
}

// A local name that is not NFC is mirrored under its NFC path and written
// back under the spelling it has.
func TestNonNFCLocalNameKeepsItsSpelling(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	a := tm.founder("a", map[string]string{"x.md": "x\n"})
	b := tm.join(a, "b")
	nfd := norm.NFD.String("Café/Résumé.md")
	b.write(t, nfd, "v1\n")
	b.sync(t)
	a.sync(t)
	if a.read(norm.NFC.String(nfd)) != "v1\n" {
		t.Fatal("not mirrored under the NFC path")
	}
	a.write(t, norm.NFC.String(nfd), "v2\n")
	a.sync(t)
	b.sync(t)
	f := b.files(t)
	if len(f) != 2 || f[norm.NFC.String(nfd)] != "v2\n" {
		t.Fatalf("b: %v", f)
	}
	entries, _ := os.ReadDir(b.vault)
	var cafe []string
	for _, e := range entries {
		if norm.NFC.String(e.Name()) == norm.NFC.String("Café") {
			cafe = append(cafe, e.Name())
		}
	}
	if len(cafe) != 1 || cafe[0] != norm.NFD.String("Café") {
		t.Fatalf("folder spellings on b: %q", cafe)
	}
}

// A vault file that cannot be read is skipped and its object kept; a note
// that cannot be written is skipped, its object kept, and retried.
func TestUnreadableAndUnwritableFiles(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("permissions do not apply to root")
	}
	tm := newTeam(t)
	a := tm.founder("a", map[string]string{"Secret.md": "s\n", "Notes/N.md": "n\n"})
	b := tm.join(a, "b")
	os.Chmod(a.path("Secret.md"), 0o000)
	defer os.Chmod(a.path("Secret.md"), 0o644)
	res := a.sync(t)
	if !strings.Contains(strings.Join(res.Warnings, "\n"), "Secret.md") {
		t.Fatalf("no warning: %v", res.Warnings)
	}
	b.sync(t)
	if b.read("Secret.md") != "s\n" {
		t.Fatal("an unreadable file was published as deleted")
	}
	os.Chmod(a.path("Secret.md"), 0o644)

	// b's Notes folder is replaced by a file; a's edit waits.
	os.RemoveAll(b.path("Notes"))
	b.write(t, "Notes", "a file where a folder was\n")
	a.write(t, "Notes/N.md", "n2\n")
	a.write(t, "Notes/New.md", "new\n")
	a.sync(t)
	res = b.sync(t)
	if !strings.Contains(strings.Join(res.Warnings, "\n"), "Notes/New.md") {
		t.Fatalf("no warning: %v", res.Warnings)
	}
	kr := a.keyring(t)
	if !strings.Contains(gitT(t, tm.bare, "ls-tree", "-r", "--name-only", "main"), kr.objectPath("Notes/New.md")) {
		t.Fatal("the object of an unwritable note was removed")
	}
	removeFile(t, b, "Notes")
	b.sync(t)
	if b.read("Notes/New.md") != "new\n" || b.read("Notes/N.md") != "n2\n" {
		t.Fatalf("the waiting notes were not retried: %q %q", b.read("Notes/New.md"), b.read("Notes/N.md"))
	}
}

// Decrypted objects with hostile paths or a name that is not the HMAC of
// their path are skipped with a warning and nothing leaves the vault.
func TestHostileObjectsAreSkipped(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	a := tm.founder("a", map[string]string{"x.md": "x\n"})
	b := tm.join(a, "b")
	for _, p := range []string{"../escape.md", "/abs.md", ".git/config", "a/../../b.md", "‌.git/hooks", "GIT~1/x", "dir/.hidden", norm.NFD.String("é.md")} {
		injectObject(t, a, p, "evil\n", "")
	}
	injectObject(t, a, "Real.md", "mismatched\n", "Other.md")
	res := b.sync(t)
	if n := strings.Count(strings.Join(res.Warnings, "\n"), "skipped"); n != 9 {
		t.Fatalf("expected 9 skipped objects, got %d: %v", n, res.Warnings)
	}
	if f := b.files(t); len(f) != 1 {
		t.Fatalf("hostile objects reached the vault: %v", f)
	}
	if exists(filepath.Join(tm.tmp, "b", "escape.md")) || exists(filepath.Join(b.vault, ".git")) {
		t.Fatal("wrote outside the vault")
	}
}

// injectObject commits an object for path p with content directly into
// m's encrypted repository and pushes it, as a buggy or foreign client
// would. With nameOf set, the object is stored under that path's name.
func injectObject(t *testing.T, m *machine, p, content, nameOf string) {
	t.Helper()
	kr := m.keyring(t)
	if nameOf == "" {
		nameOf = p
	}
	obj := kr.objectPath(nameOf)
	cipher := encrypt(packObject(p, []byte(content)), kr.newest().Recipient())
	full := filepath.Join(m.c.dir, obj)
	os.MkdirAll(filepath.Dir(full), 0o700)
	os.WriteFile(full, cipher, 0o600)
	gitT(t, m.c.dir, "add", "-A", ".")
	gitT(t, m.c.dir, "commit", "-q", "-m", "sync")
	gitT(t, m.c.dir, "push", "-q", "origin", "HEAD:refs/heads/main")
	idx := m.c.loadIndex()
	idx.Head = gitT(t, m.c.dir, "rev-parse", "HEAD")
	m.c.saveIndex(idx)
}

func TestFormat(t *testing.T) {
	for n, want := range map[int]int{0: 1024, 1024: 1024, 1025: 2048, 64 * 1024: 64 * 1024, 64*1024 + 1: 67584} {
		if got := paddedLength(n); got != want {
			t.Errorf("paddedLength(%d) = %d, want %d", n, got, want)
		}
	}
	kr := newKeyring()
	p, content, err := unpackObject(packObject("Notes/A b.md", []byte("x\x00y")))
	if err != nil || p != "Notes/A b.md" || string(content) != "x\x00y" {
		t.Fatalf("object round trip: %q %q %v", p, content, err)
	}
	id, _ := GenerateIdentity(filepath.Join(t.TempDir(), "k"), "me")
	m, kr2, err := unpackMember(packMember(id.Member(), kr))
	if err != nil || m != id.Member() || string(packMember(m, kr2)) != string(packMember(m, kr)) || string(kr2.nameKey) != string(kr.nameKey) {
		t.Fatalf("member round trip: %v", err)
	}
	other := &keyring{nameKey: kr.nameKey, keys: append([]vaultKey(nil), kr.keys...)}
	kr.rotate()
	other.rotate()
	kr.union(other)
	if !needsRotation(kr) {
		t.Fatal("two concurrent rotations do not ask for another")
	}
	kr.rotate()
	if needsRotation(kr) || len(kr.keys) != 4 {
		t.Fatal("rotation after a join")
	}
	for _, bad := range []string{"", "/a", "a//b", "a/./b", "..", ".x", "a\nb", "a\\b", "git~1", "GIT~12/x", norm.NFD.String("é")} {
		if CheckPath(bad) == nil {
			t.Errorf("CheckPath(%q) accepted", bad)
		}
	}
	for _, good := range []string{"a.md", "Notes/ü.md", "a b/c.md", "x‌y.md"} {
		if err := CheckPath(good); err != nil {
			t.Errorf("CheckPath(%q): %v", good, err)
		}
	}
	if !strings.HasPrefix(fmt.Sprint(Redact("https://user:tok@host/x?token=abc")), "https://***@host/x?token=***") {
		t.Error(Redact("https://user:tok@host/x?token=abc"))
	}
}

func needsRotation(kr *keyring) bool { return kr.keys[0].gen < len(kr.keys) }

// Global git settings that would keep files out of commits or change
// their bytes do not apply to the encrypted repository.
func TestGlobalGitConfigDoesNotApply(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "ignore"), []byte("keys/\no/\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "attributes"), []byte("* filter=broken\n"), 0o644)
	cfg := fmt.Sprintf("[core]\n\texcludesFile = %s\n\tattributesFile = %s\n\tautocrlf = true\n[filter \"broken\"]\n\tclean = false\n\trequired = true\n",
		filepath.Join(dir, "ignore"), filepath.Join(dir, "attributes"))
	os.WriteFile(filepath.Join(dir, "gitconfig"), []byte(cfg), 0o644)
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(dir, "gitconfig"))
	tm := newTeam(t)
	a := tm.founder("a", map[string]string{"A.md": "a\r\n"})
	b := tm.join(a, "b")
	if b.read("A.md") != "a\r\n" || len(strings.Fields(gitT(t, tm.bare, "ls-tree", "-r", "--name-only", "main", "--", "keys"))) != 2 {
		t.Fatalf("b has %q", b.files(t))
	}
}

// Lock files a git command killed mid-way left behind do not block syncing.
func TestStaleGitLocksAreCleared(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	a := tm.founder("a", map[string]string{"N.md": "old\n"})
	for _, f := range []string{"index.lock", "HEAD.lock", "refs/heads/main.lock"} {
		os.WriteFile(filepath.Join(a.c.gitDir(), f), nil, 0o644)
	}
	a.write(t, "N.md", "new\n")
	if res, err := a.c.Sync(); err != nil || !res.Pushed {
		t.Fatalf("sync: %v", err)
	}
}
