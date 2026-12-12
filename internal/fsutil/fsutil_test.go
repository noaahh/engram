package fsutil

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Expected values come from pathlib.PurePosixPath on CPython 3.14.
func TestPurePathPartsMatchPathlib(t *testing.T) {
	for _, tc := range []struct {
		in, name, suffix, stem, norm string
		parts                        []string
	}{
		{".bashrc", ".bashrc", "", ".bashrc", ".bashrc", []string{".bashrc"}},
		{"a/b.tar.gz", "b.tar.gz", ".gz", "b.tar", "a/b.tar.gz", []string{"a", "b.tar.gz"}},
		{"a/b.", "b.", ".", "b", "a/b.", []string{"a", "b."}},
		{"a/.b.c", ".b.c", ".c", ".b", "a/.b.c", []string{"a", ".b.c"}},
		{"/x/y/", "y", "", "y", "/x/y", []string{"/", "x", "y"}},
		{"a//b/./c", "c", "", "c", "a/b/c", []string{"a", "b", "c"}},
	} {
		if got := PathParts(tc.in); !slices.Equal(got, tc.parts) {
			t.Errorf("PathParts(%q) = %q", tc.in, got)
		}
		if Name(tc.in) != tc.name || Suffix(tc.in) != tc.suffix || Stem(tc.in) != tc.stem || Normalize(tc.in) != tc.norm {
			t.Errorf("%q: name %q suffix %q stem %q norm %q", tc.in, Name(tc.in), Suffix(tc.in), Stem(tc.in), Normalize(tc.in))
		}
	}
}

func TestResolveFollowsLinksAndToleratesMissingParts(t *testing.T) {
	tmp, _ := filepath.EvalSymlinks(t.TempDir())
	real := filepath.Join(tmp, "real")
	os.Mkdir(real, 0o755)
	os.Symlink(real, filepath.Join(tmp, "link"))
	if got := Resolve(filepath.Join(tmp, "link", "missing", "..", "x.md")); got != filepath.Join(real, "x.md") {
		t.Fatalf("got %s", got)
	}
	// A symlink loop must not hang or panic.
	os.Symlink(filepath.Join(tmp, "loop2"), filepath.Join(tmp, "loop1"))
	os.Symlink(filepath.Join(tmp, "loop1"), filepath.Join(tmp, "loop2"))
	_ = Resolve(filepath.Join(tmp, "loop1", "x"))
}

func TestIsRelativeToIsByComponent(t *testing.T) {
	if IsRelativeTo("/vault-evil/x", "/vault") || !IsRelativeTo("/vault/x", "/vault") || !IsRelativeTo("/vault", "/vault") {
		t.Fatal("prefix confusion")
	}
}

func TestAtomicWriteKeepsModeAndLeavesNoTemp(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "n.md")
	os.WriteFile(p, []byte("a"), 0o600)
	if err := AtomicWrite(p, []byte("b")); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(p)
	entries, _ := os.ReadDir(dir)
	if st.Mode().Perm() != 0o600 || len(entries) != 1 {
		t.Fatalf("mode %v, entries %v", st.Mode().Perm(), entries)
	}
}

func TestOpenedPathNamesTheRealFile(t *testing.T) {
	tmp := t.TempDir()
	real := filepath.Join(tmp, "real")
	os.MkdirAll(real, 0o755)
	os.WriteFile(filepath.Join(real, "f.txt"), nil, 0o644)
	os.Symlink(real, filepath.Join(tmp, "link"))
	f, err := os.Open(filepath.Join(tmp, "link", "f.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// Moving the folder afterwards changes what the kernel reports, since it
	// tracks the open file, not the path it was opened by.
	os.Rename(real, filepath.Join(tmp, "moved"))
	got, err := OpenedPath(f)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(Resolve(tmp), "moved", "f.txt"); got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}
