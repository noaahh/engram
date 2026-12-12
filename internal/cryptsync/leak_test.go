package cryptsync

import (
	"strings"
	"testing"
)

// Whoever reads the remote without a member key sees no note text, file
// names or folder names in any blob of any commit, object sizes come in
// padding buckets, and commits carry no names, clocks or signatures.
func TestRemoteHoldsNoPlaintext(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	secrets := map[string]string{
		"Projects/Zanzibar/Launch plan.md": "codeword marmalade\n",
		"People/Ottoline.md":               "phone quokka\n",
		"Big.md":                           strings.Repeat("aardvark ", 9000),
	}
	a := tm.founder("alicia", secrets)
	b := tm.join(a, "bertram")
	a.write(t, "People/Ottoline.md", "phone quokka changed\n")
	a.sync(t)
	b.write(t, "People/Ottoline.md", "phone quokka conflicting\n")
	b.sync(t)
	if _, _, err := a.c.Remove("bertram"); err != nil {
		t.Fatal(err)
	}
	words := []string{"marmalade", "quokka", "aardvark", "Zanzibar", "Launch", "Ottoline", "Projects", "People", "conflict", "alicia", "bertram"}
	kr := a.keyring(t)
	blobs := gitT(t, tm.bare, "rev-list", "--objects", "--all")
	for _, line := range strings.Split(blobs, "\n") {
		sha, name, _ := strings.Cut(line, " ")
		for _, w := range words {
			if strings.Contains(name, strings.TrimSpace(w)) {
				t.Fatalf("a tree entry names %q: %s", w, name)
			}
		}
		kind := gitT(t, tm.bare, "cat-file", "-t", sha)
		data := gitBytes(t, tm.bare, "cat-file", kind, sha)
		for _, w := range words {
			if strings.Contains(string(data), w) {
				t.Fatalf("%s %s contains %q", kind, sha, w)
			}
		}
		if kind == "blob" {
			plain, err := decrypt(data, kr.identities()...)
			if err != nil {
				continue // keyring files of removed keys, or b's under the old key
			}
			if len(plain) != paddedLength(len(plain)) {
				t.Fatalf("blob %s has an unpadded plaintext of %d bytes", sha, len(plain))
			}
		}
	}
	for _, c := range strings.Split(gitT(t, tm.bare, "log", "--all", "--format=%an|%ae|%ad|%cn|%ce|%cd|%s|%G?|%b", "--date=raw"), "\n") {
		if c != "engram|engram@invalid|946684800 +0000|engram|engram@invalid|946684800 +0000|sync|N|" {
			t.Fatalf("commit metadata is not neutral: %q", c)
		}
	}
}
