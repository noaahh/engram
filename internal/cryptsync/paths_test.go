package cryptsync

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/text/unicode/norm"
)

const (
	cafeNFC = "Notes/Caf\U000000e9.md"
	cafeNFD = "Notes/Cafe\U00000301.md"
)

func pairOn(t *testing.T, dir string) (*team, *machine, *machine) {
	t.Helper()
	tm := newTeam(t)
	alice := tm.founder("alice", map[string]string{"Notes/Shared.md": note("shared")})
	bob := tm.newMachine("bob")
	if dir != "" {
		bob.vault = filepath.Join(dir, "bobvault-"+newID()[:6])
		os.MkdirAll(bob.vault, 0o755)
		t.Cleanup(func() { os.RemoveAll(bob.vault) })
		bob.reload()
	}
	alice.add(t, bob)
	tm.joinExisting(bob)
	alice.sync(t)
	bob.sync(t)
	return tm, alice, bob
}

// normInsensitive probes whether the file system holding dir finds a file
// named in NFD under its NFC spelling, as APFS and HFS+ do and ext4 does not.
func normInsensitive(t *testing.T, dir string) bool {
	t.Helper()
	d, err := os.MkdirTemp(dir, "norm-probe-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(d)
	if err := os.WriteFile(filepath.Join(d, "e\u0301"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = os.Lstat(filepath.Join(d, "\u00e9"))
	return err == nil
}

// entriesLike lists the names in dir (vault-relative) that are prefix in NFC.
func entriesLike(t *testing.T, m *machine, dir, prefix string) []string {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(m.vault, filepath.FromSlash(dir)))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		if strings.HasPrefix(norm.NFC.String(e.Name()), prefix) {
			out = append(out, e.Name())
		}
	}
	return out
}

func TestNFDNameReceivesRemoteEditsAndPublishes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, env, initial string }{
		{"default", "", cafeNFD},
		{"hfs", "ENGRAM_TEST_HFS", cafeNFC},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := ""
			if tc.env != "" {
				dir = os.Getenv(tc.env)
				if dir == "" {
					t.Skip("set " + tc.env)
				}
			}
			_, alice, bob := pairOn(t, dir)
			bob.write(tc.initial, note("v1"))
			bob.sync(t)
			alice.sync(t)
			if alice.read(t, cafeNFC) != note("v1") {
				t.Fatal("alice did not receive the note")
			}
			alice.write(cafeNFC, note("v2 from alice"))
			alice.sync(t)
			res := bob.sync(t)
			if len(res.Conflicts) != 0 || anyContains(res.Warnings, "not synced in this vault") {
				t.Fatalf("bob failed to take remote edit to NFD file: %+v", res)
			}
			if got := bob.read(t, tc.initial); got != note("v2 from alice") {
				t.Fatalf("bob holds %q, want v2 from alice", got)
			}
			// The edit replaced the file under the spelling bob's vault has,
			// and made no second file next to it.
			names := entriesLike(t, bob, "Notes", "Caf")
			if len(names) != 1 {
				t.Fatalf("bob holds %q, want one note", names)
			}
			if !normInsensitive(t, bob.vault) && "Notes/"+names[0] != tc.initial {
				t.Fatalf("bob's note is spelled %q now, want %q", names[0], tc.initial)
			}
			bob.write(tc.initial, note("v3 from bob"))
			res = bob.sync(t)
			if len(res.Conflicts) != 0 || !res.Pushed {
				t.Fatalf("bob failed to publish edit to NFD file: %+v", res)
			}
			alice.sync(t)
			if got := alice.read(t, cafeNFC); got != note("v3 from bob") {
				t.Fatalf("alice holds %q, want v3 from bob", got)
			}
		})
	}
}

func TestNFDNoteLeftAsideIsPutBack(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, env, write string }{
		{"nfd", "", cafeNFD},
		{"hfs", "ENGRAM_TEST_HFS", cafeNFC},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := ""
			if tc.env != "" {
				dir = os.Getenv(tc.env)
				if dir == "" {
					t.Skip("set " + tc.env)
				}
			}
			_, alice, bob := pairOn(t, dir)
			bob.write(tc.write, note("precious"))
			bob.sync(t)
			alice.sync(t)
			ents, _ := os.ReadDir(filepath.Join(bob.vault, "Notes"))
			var disk string
			for _, e := range ents {
				if strings.HasPrefix(e.Name(), "Caf") {
					disk = "Notes/" + e.Name()
				}
			}
			a := &applier{root: bob.vault}
			aside := a.newAside(disk)
			os.MkdirAll(filepath.Dir(aside), 0o700)
			if err := os.Rename(filepath.Join(bob.vault, disk), aside); err != nil {
				t.Fatal(err)
			}
			res := bob.sync(t)
			if !anyContains(res.Warnings, "put "+cafeNFC+" back") {
				t.Fatalf("expected put-back warning, got %+v", res.Warnings)
			}
			alice.sync(t)
			if !fileExists(filepath.Join(alice.vault, cafeNFC)) || alice.read(t, cafeNFC) != note("precious") {
				t.Fatal("the note left aside on bob's side is gone from alice's vault")
			}
			// It is back under the name it had; a file system that keeps
			// Unicode spellings apart does not find it under the NFC one.
			if got := entriesLike(t, bob, "Notes", "Caf"); len(got) != 1 || "Notes/"+got[0] != disk {
				t.Fatalf("bob holds %q, want the note back at %q", got, disk)
			}
			if bob.read(t, disk) != note("precious") {
				t.Fatal("the note put back lost its text")
			}
			if fileExists(filepath.Join(bob.vault, cafeNFC)) != (disk == cafeNFC || normInsensitive(t, bob.vault)) {
				t.Fatal("the note put back is not found under the spellings this file system maps to it")
			}
		})
	}
}

func TestInodeEquivalenceRenameDoesNotStallPeer(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, env, from, to string }{
		{"apfs-cherokee", "", "Notes/\U000013a0.md", "Notes/\U0000ab70.md"},
		{"hfs-zwnj", "ENGRAM_TEST_HFS", "Notes/\U00000645\U00000649\U00000645.md", "Notes/\U00000645\U0000200c\U00000649\U00000645.md"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := ""
			if tc.env != "" {
				dir = os.Getenv(tc.env)
				if dir == "" {
					t.Skip("set " + tc.env)
				}
			}
			tm, alice, bob := pairOn(t, dir)
			alice.write(tc.from, note("title"))
			alice.sync(t)
			bob.sync(t)
			alice.rename(tc.from, tc.to)
			alice.sync(t)
			bob.write("Notes/Bob.md", note("bob's work"))
			if _, err := bob.c.Sync(); err != nil {
				t.Fatalf("bob's sync stalled after peer rename: %v", err)
			}
			if _, ok := tm.decryptHead(t, alice)["Notes/Bob.md"]; !ok {
				t.Fatal("bob's unrelated note never reached the remote")
			}
		})
	}
}

func TestFoldTwinMoveNeverClobbersPinnedEdit(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, env, upper, lower string }{
		{"cs-apfs", "ENGRAM_TEST_CS", "Notes/Foo.md", "Notes/foo.md"},
		{"hfs", "ENGRAM_TEST_HFS", "Notes/Strasse.md", "Notes/Stra\U000000dfe.md"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := os.Getenv(tc.env)
			if dir == "" {
				t.Skip("set " + tc.env)
			}
			for range 8 {
				_, alice, bob := pairOn(t, dir)
				alice.write(tc.upper, note("A original"))
				alice.sync(t)
				bob.sync(t)
				alice.rename(tc.upper, "Notes/Bar.md")
				alice.sync(t)
				alice.write(tc.upper, "")
				alice.sync(t)
				bob.write(tc.upper, note("C bob's unsynced edit"))
				bob.write(tc.lower, "")
				bob.write("Notes/Bar.md/.DS_Store", "finder")
				bob.c.Sync()
				found := false
				filepath.WalkDir(bob.vault, func(p string, d os.DirEntry, err error) error {
					if err == nil && d.Type().IsRegular() {
						if b, _ := os.ReadFile(p); strings.Contains(string(b), "C bob's unsynced edit") {
							found = true
						}
					}
					return nil
				})
				if !found {
					t.Fatal("bob's unsynced edit was overwritten without a copy")
				}
			}
		})
	}
}

func TestMaxLengthPathFitsWithAsidePrefix(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	vaultLen := 224
	pad := vaultLen - len(base) - len("/bobvault-xxxxxx") - 1
	if pad < 1 {
		t.Skip("temp dir too long")
	}
	dir := filepath.Join(base, strings.Repeat("p", pad))
	os.MkdirAll(dir, 0o755)
	_, alice, bob := pairOn(t, dir)
	seg := strings.Repeat("d", 200)
	// Exact maxPathBytes (720): 200 + 1 + 200 + 1 + 200 + 1 + 114 + 3 = 720.
	long := strings.Join([]string{seg, seg, seg, strings.Repeat("e", maxPathBytes-603-3) + ".md"}, "/")
	if len(long) != maxPathBytes || CheckPath(long) != nil {
		t.Fatalf("len %d: %v", len(long), CheckPath(long))
	}
	alice.write(long, note("v1"))
	alice.sync(t)
	bob.sync(t)
	alice.write(long, note("v2"))
	alice.sync(t)
	bob.sync(t)
	if b, _ := os.ReadFile(filepath.Join(bob.vault, long)); string(b) != note("v2") {
		t.Fatalf("edit to %d-byte path failed in %d-byte vault: got %q", len(long), len(bob.vault), b)
	}
	alice.remove(long)
	alice.sync(t)
	bob.sync(t)
	if fileExists(filepath.Join(bob.vault, long)) {
		t.Fatal("delete of max-length path was not applied")
	}
}

// The rules file syncs like any other file, as with plain git sync.
func TestRulesFileSyncsLikeAnyOtherFile(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	bob.write("AGENTS.md", "# team rules\n")
	bob.sync(t)
	alice.sync(t)
	alice.write("AGENTS.md", "# team rules\n- one more\n")
	alice.sync(t)
	bob.sync(t)
	if got := bob.read(t, "AGENTS.md"); got != "# team rules\n- one more\n" {
		t.Fatalf("AGENTS.md did not sync: %q", got)
	}
	if _, ok := tm.decryptHead(t, bob)["AGENTS.md"]; !ok {
		t.Fatal("AGENTS.md is not on the remote")
	}
}

func TestRenameIntoUnwritableFolderKeepsLocalFile(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	alice.write("Notes/N.md", "v1\n")
	alice.sync(t)
	bob.sync(t)
	outside := filepath.Join(tm.tmp, "outside")
	os.MkdirAll(outside, 0o755)
	os.Symlink(outside, filepath.Join(bob.vault, "Linked"))
	alice.rename("Notes/N.md", "Linked/N.md")
	alice.sync(t)
	res := bob.sync(t)
	if !anyContains(res.Warnings, "not synced in this vault") {
		t.Fatalf("expected deferral warning: %+v", res)
	}
	if !fileExists(filepath.Join(bob.vault, "Notes", "N.md")) {
		t.Fatal("bob's vault lost Notes/N.md when rename into unwritable folder was deferred")
	}
	// Once the symlink is removed, the rename completes cleanly.
	os.Remove(filepath.Join(bob.vault, "Linked"))
	bob.sync(t)
	if !fileExists(filepath.Join(bob.vault, "Linked", "N.md")) || fileExists(filepath.Join(bob.vault, "Notes", "N.md")) {
		t.Fatalf("deferred rename did not complete once folder became writable: %v", bob.files())
	}
}

func TestCopyNoReplaceFallback(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	dst := filepath.Join(dir, "dst")
	os.WriteFile(src, []byte("payload\n"), 0o644)
	os.WriteFile(dst, []byte("existing\n"), 0o644)
	if err := copyNoReplace(src, dst); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("copyNoReplace overwrote existing file: %v", err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "existing\n" {
		t.Fatalf("existing file altered: %q", b)
	}
	os.Remove(dst)
	if err := copyNoReplace(src, dst); err != nil {
		t.Fatalf("copyNoReplace into free target failed: %v", err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "payload\n" {
		t.Fatalf("copied content mismatch: %q", b)
	}
}

func TestVaultWithoutHardLinksOrExclusiveRename(t *testing.T) {
	t.Parallel()
	dir := os.Getenv("ENGRAM_REVIEW_EXFAT")
	if dir == "" {
		t.Skip("set ENGRAM_REVIEW_EXFAT to a folder on an exFAT volume")
	}
	tm := newTeam(t)
	alice := tm.founder("alice", map[string]string{"Notes/Shared.md": "v1\n"})
	bob := tm.newMachine("bob")
	vault := filepath.Join(dir, fmt.Sprintf("bob-%d", os.Getpid()))
	os.RemoveAll(vault)
	os.MkdirAll(vault, 0o755)
	defer os.RemoveAll(vault)
	bob.vault = vault
	bob.write("Notes/BobOwn.md", "bob's own note\n")
	cfg := *bob.cfg
	cfg.Vault = vault
	cfg.CryptDir = filepath.Join(tm.tmp, "bob", "crypt")
	bob.cfg = &cfg
	bob.c = New(bob.cfg, bob.mu, nil)
	alice.add(t, bob)
	tm.joinExisting(bob)
	alice.sync(t)
	alice.write("Notes/BobOwn.md", "bob's own note\nalice's edit\n")
	alice.sync(t)
	bob.sync(t)
	if got := bob.read(t, "Notes/BobOwn.md"); got != "bob's own note\nalice's edit\n" {
		t.Fatalf("exFAT overwrite failed: got %q", got)
	}
}

// nfcFiles is m's vault keyed by logical path.
func nfcFiles(m *machine) map[string]string {
	out := map[string]string{}
	for p, s := range m.files() {
		out[norm.NFC.String(p)] = s
	}
	return out
}

// A note received in a folder this vault spells in NFD goes into that
// folder, not into a second one spelled in NFC.
func TestNFDFolderReceivesNewNotes(t *testing.T) {
	t.Parallel()
	tm, alice, bob := pairOn(t, "")
	bob.write("Cafe\u0301/Mine.md", note("bob"))
	bob.sync(t)
	alice.sync(t)
	alice.write("Caf\u00e9/Theirs.md", note("alice"))
	alice.write("Caf\u00e9/Mine.md", note("bob\nalice"))
	alice.sync(t)
	bob.sync(t)
	if dirs := entriesLike(t, bob, "", "Caf"); len(dirs) != 1 || dirs[0] != "Cafe\u0301" {
		t.Fatalf("bob holds the folders %q, want the one spelled in NFD", dirs)
	}
	if bob.read(t, "Cafe\u0301/Theirs.md") != note("alice") || bob.read(t, "Cafe\u0301/Mine.md") != note("bob\nalice") {
		t.Fatalf("%s", dump(bob.files()))
	}
	if bob.pending(t) != 0 {
		t.Fatal("bob has pending changes")
	}
	if !mapsEqual(nfcFiles(bob), alice.files()) || !mapsEqual(alice.files(), tm.decryptHead(t, alice)) {
		t.Fatalf("vaults differ:\n%s---\n%s", dump(alice.files()), dump(bob.files()))
	}
}

// Two notes whose names are equal in NFC, which only a file system that
// keeps Unicode spellings apart holds, both survive and reach every
// machine: the one spelled in NFC keeps the name, the other is renamed to
// a conflict copy, and a remote edit goes to the one that keeps the name.
func TestNormalizationTwinsBothSurvive(t *testing.T) {
	t.Parallel()
	if normInsensitive(t, t.TempDir()) {
		t.Skip("needs a file system that keeps Unicode spellings apart to hold both names")
	}
	for _, tc := range []struct{ name, first, second string }{
		{"nfc-first", cafeNFC, cafeNFD},
		{"nfd-first", cafeNFD, cafeNFC},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, alice, bob := pairOn(t, "")
			bob.write(tc.first, note("first"))
			bob.sync(t)
			alice.sync(t)
			bob.write(tc.second, note("second"))
			if !strings.Contains(doctor(bob), "up to Unicode normalization") {
				t.Fatalf("the doctor does not name the twin:\n%s", doctor(bob))
			}
			alice.write(cafeNFC, note("first\nalice"))
			alice.sync(t)
			res := bob.sync(t)
			if !anyContains(res.Warnings, "up to Unicode normalization; renamed it to") {
				t.Fatalf("%+v", res.Warnings)
			}
			alice.sync(t)
			bob.sync(t)
			got := alice.files()
			if got[cafeNFC] != note("first\nalice") {
				t.Fatalf("alice's edit is not at %s:\n%s", cafeNFC, dump(got))
			}
			texts := map[string]bool{}
			for _, s := range got {
				texts[s] = true
			}
			for _, want := range []string{note("first\nalice"), note("second")} {
				if !texts[want] {
					t.Fatalf("%q is in no file:\n%s", want, dump(got))
				}
			}
			if !mapsEqual(nfcFiles(bob), got) {
				t.Fatalf("vaults differ:\n%s---\n%s", dump(got), dump(bob.files()))
			}
			if bob.pending(t) != 0 || strings.Contains(doctor(bob), "Unicode normalization") {
				t.Fatalf("bob still has a twin:\n%s", doctor(bob))
			}
		})
	}
}
