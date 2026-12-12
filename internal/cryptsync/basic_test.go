package cryptsync

import (
	"testing"
)

func TestPairSetupAndPropagation(t *testing.T) {
	t.Parallel()
	tm := newTeam(t)
	alice, bob := tm.pair()
	sameFiles(t, alice, bob)
	bob.write("Notes/FromBob.md", note("from bob"))
	res := bob.sync(t)
	if !res.Pushed {
		t.Fatalf("bob did not push: %+v", res)
	}
	alice.sync(t)
	sameFiles(t, alice, bob)
	if alice.read(t, "Notes/FromBob.md") != note("from bob") {
		t.Fatal("note not propagated")
	}
	if alice.pending(t) != 0 || bob.pending(t) != 0 {
		t.Fatal("pending changes left")
	}
}
