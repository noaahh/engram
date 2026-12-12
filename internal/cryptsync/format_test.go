package cryptsync

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"filippo.io/age"
)

func TestPaddedLengthBuckets(t *testing.T) {
	t.Parallel()
	cases := map[int]int{0: 1024, 1: 1024, 1024: 1024, 1025: 2048, 5000: 5120, 65536: 65536}
	for n, want := range cases {
		if got := paddedLength(n); got != want {
			t.Errorf("paddedLength(%d) = %d, want %d", n, got, want)
		}
	}
	for n := 1; n < 4<<20; n = n*3/2 + 7 {
		p := paddedLength(n)
		if p < n {
			t.Fatalf("paddedLength(%d) = %d is shorter", n, p)
		}
		if n > 64*1024 && float64(p-n)/float64(n) > 0.12 {
			t.Fatalf("paddedLength(%d) = %d wastes more than 12%%", n, p)
		}
	}
	// Above 64 KiB, Padme leaves few distinct sizes.
	sizes := map[int]bool{}
	for n := 100_000; n < 110_000; n++ {
		sizes[paddedLength(n)] = true
	}
	if len(sizes) > 6 {
		t.Fatalf("%d distinct padded sizes between 100000 and 110000", len(sizes))
	}
}

func TestEnvelopeRoundTripAndChecks(t *testing.T) {
	t.Parallel()
	id := newID()
	content := []byte("hello\x00world\n")
	env := packEnvelope(id, "Notes/Über.md", "digest", content)
	if len(env) != 1024 {
		t.Fatalf("envelope not padded: %d", len(env))
	}
	p, to, got, err := unpackEnvelope(id, env)
	if err != nil || p != "Notes/Über.md" || to != "digest" || !bytes.Equal(got, content) {
		t.Fatalf("round trip: %q %q %q %v", p, to, got, err)
	}
	if _, _, _, err := unpackEnvelope(newID(), env); err == nil || !strings.Contains(err.Error(), "claims to be") {
		t.Fatalf("an object moved to another id was accepted: %v", err)
	}
	for _, evil := range []string{"../x.md", "/etc/passwd", ".git/hooks/pre-commit", "a/../../b", "Notes/.obsidian/x", "a\\b",
		".engram-crypt/engram-state.json", "", "a//b", "x\ny", "\u200c.git/config", "GIT~1/config", "Notes/. ./x"} {
		if _, _, _, err := unpackEnvelope(id, packEnvelope(id, evil, "", nil)); err == nil {
			t.Errorf("unsafe path %q accepted", evil)
		}
	}
	nfd := "Notes/U\u0308ber.md"
	if err := CheckPath(nfd); err == nil {
		t.Error("a path that is not NFC was accepted")
	}
	if err := CheckPath("AGENTS.md"); err != nil {
		t.Errorf("the rules file is refused: %v", err)
	}
}

func TestMembersFileRoundTripAndChecks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	a, _ := GenerateIdentity(filepath.Join(dir, "a"), "alice")
	b, _ := GenerateIdentity(filepath.Join(dir, "b"), "bob")
	ms := []Member{b.Member(), a.Member()}
	raw := packMembers(ms)
	if len(raw)%1024 != 0 {
		t.Fatalf("members file not padded: %d", len(raw))
	}
	got, err := unpackMembers(raw)
	if err != nil || len(got) != 2 || setDigest(got) != setDigest(ms) {
		t.Fatalf("round trip: %v %v", got, err)
	}
	if setDigest([]Member{a.Member()}) == setDigest(ms) {
		t.Fatal("different sets share a digest")
	}
	relabelled := []Member{{Recipient: a.Recipient(), Label: "x"}, b.Member()}
	if setDigest(relabelled) != setDigest(ms) {
		t.Fatal("a label changed the set digest")
	}
	if _, err := unpackMembers(packMembers([]Member{a.Member(), a.Member()})); err == nil {
		t.Fatal("a key listed twice was accepted")
	}
	classic, _ := age.GenerateX25519Identity()
	if _, err := NewMember(classic.Recipient().String(), "old"); err == nil {
		t.Fatal("a classic X25519 recipient was accepted as a member")
	}
	if _, err := NewMember(a.Recipient(), "al ice"); err == nil {
		t.Fatal("a label with a space was accepted")
	}
}

func TestMemberListsMergePerKey(t *testing.T) {
	t.Parallel()
	m := func(names ...string) []Member {
		var out []Member
		for _, n := range names {
			out = append(out, Member{Recipient: "age1pq1" + n, Label: n})
		}
		return out
	}
	names := func(ms []Member) string {
		var out []string
		for _, x := range ms {
			out = append(out, x.Label)
		}
		return strings.Join(out, ",")
	}
	cases := []struct {
		base, ours, theirs []Member
		want               string
	}{
		{m("a", "b"), m("a", "b"), m("a", "b", "c"), "a,b,c"},           // added there
		{m("a", "b"), m("a", "b", "d"), m("a", "b", "c"), "a,b,c,d"},    // added on both sides
		{m("a", "b", "c"), m("a", "b"), m("a", "b", "c", "d"), "a,b,d"}, // removed here, added there
		{m("a", "b", "c"), m("a", "b", "c"), m("a", "c"), "a,c"},        // removed there
		{m("a", "b", "c"), m("a", "c"), m("a", "b"), "a"},               // removed on both sides
		{nil, m("a", "b"), m("a", "c"), "a"},                            // no known base: only keys on both sides
	}
	for i, tc := range cases {
		if got := names(mergeMembers(tc.base, tc.ours, tc.theirs)); got != tc.want {
			t.Errorf("case %d: got %s, want %s", i, got, tc.want)
		}
	}
}

func TestRedactRemovesCredentials(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"fatal: unable to access 'https://bob:hunter2@host/x.git/'":      "fatal: unable to access 'https://***@host/x.git/'",
		"fatal: unable to access 'HTTPS://ghp_abc123@host/x.git/'":       "fatal: unable to access 'HTTPS://***@host/x.git/'",
		"remote: see https://host/x?access_token=s3cret&ref=main":        "remote: see https://host/x?access_token=***&ref=main",
		"Http://host/x?Token=abc def":                                    "Http://host/x?Token=*** def",
		"ssh: connect to host git@example.com port 22: refused":          "ssh: connect to host git@example.com port 22: refused",
		"fatal: 'ssh://git@host:2222/x.git' does not appear to be a git": "fatal: 'ssh://***@host:2222/x.git' does not appear to be a git",
	} {
		if got := redact(in); got != want {
			t.Errorf("redact(%q) = %q, want %q", in, got, want)
		}
	}
	// No secret may survive, whatever the URL's shape.
	secret := regexp.MustCompile(`S3CR[A-Z0-9_]*`)
	for _, in := range []string{
		"https://tok_S3CRA@host/r", "https://user:pa:S3CRB@host/r", "https://user:p@S3CRC@host/r",
		"https://user:p'S3CRD@host/r", "https://user:p\"S3CRE@host/r", "https://user:p S3CRF@host/r",
		"https://user:pa/S3CRG@host/r", "ssh://user:S3CRH@host:22/x", "ssh://S3CRI_tok@host/x",
		"user:S3CRJ@host:path", "https://user:p%40S3CRK@host/r", "https://host/r.git?access_token=S3CRL",
		"https://host/r.git?private_token=S3CRM&x=1", "Authorization: Basic S3CRN", "Authorization: S3CRO\nfatal: next",
		"authorization:Bearer S3CRP", "PRIVATE-TOKEN: S3CRQ", "Cookie: session=S3CRR", "HTTPS://user:S3CRS@host/r",
		"Https://S3CRT@host/r", "fatal: unable to access 'url_https://user:S3CRU@host/'",
		"error: 'http.extraheader'='Authorization: Bearer a'\\''S3CRV'",
		"remote.origin.url=https://user:S3CRX@host/r", "git+ssh://user:S3CRY@host/x", "https://user%3AS3CRZ@host/r",
		"http://user:S3CR1@[::1]:8080/r", "https://host/r.git#S3CR2", "x-access-token:S3CR3@github.com/foo",
	} {
		if got := redact(in); secret.MatchString(got) {
			t.Errorf("redact(%q) = %q keeps the secret", in, got)
		}
	}
}

func TestIdentityFileMustExistAndBePrivate(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	missing := filepath.Join(dir, "nope")
	if _, err := LoadIdentity(missing); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("missing: %v", err)
	}
	p := filepath.Join(dir, "keys", "id")
	if _, err := GenerateIdentity(p, "me"); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(p)
	dst, _ := os.Stat(filepath.Dir(p))
	if st.Mode().Perm() != 0o600 || dst.Mode().Perm() != 0o700 {
		t.Fatalf("modes %v %v", st.Mode().Perm(), dst.Mode().Perm())
	}
	if _, err := GenerateIdentity(p, "me"); err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Fatalf("overwrite: %v", err)
	}
	os.Chmod(p, 0o644)
	if _, err := LoadIdentity(p); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("group readable: %v", err)
	}
	os.Chmod(p, 0o600)
	if _, err := LoadIdentity(p); err != nil {
		t.Fatal(err)
	}
	if os.Getuid() != 0 {
		os.Chmod(p, 0o000)
		if _, err := LoadIdentity(p); err == nil || !strings.Contains(err.Error(), "cannot be read") {
			t.Fatalf("unreadable: %v", err)
		}
		os.Chmod(p, 0o600)
	}
	garbage := filepath.Join(dir, "garbage")
	os.WriteFile(garbage, []byte("not a key\n"), 0o600)
	if _, err := LoadIdentity(garbage); err == nil || !strings.Contains(err.Error(), "not a valid age identity") {
		t.Fatalf("garbage: %v", err)
	}
	classic, _ := age.GenerateX25519Identity()
	cp := filepath.Join(dir, "classic")
	os.WriteFile(cp, []byte(classic.String()+"\n"), 0o600)
	if _, err := LoadIdentity(cp); err == nil || !strings.Contains(err.Error(), "post-quantum") {
		t.Fatalf("classic: %v", err)
	}
	os.Symlink(p, filepath.Join(dir, "dirlink"))
	if err := os.Mkdir(filepath.Join(dir, "adir"), 0o700); err == nil {
		if _, err := LoadIdentity(filepath.Join(dir, "adir")); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("directory: %v", err)
		}
	}
}

func TestIdentityFileIsAStandardAgeIdentityFile(t *testing.T) {
	t.Parallel()
	// The identity file is a standard age identity file, so the age tools
	// (and anything else that reads them) can decrypt the objects too.
	dir := t.TempDir()
	p := filepath.Join(dir, "k")
	id, _ := GenerateIdentity(p, "me")
	data, _ := os.ReadFile(p)
	ids, err := age.ParseIdentities(bytes.NewReader(data))
	if err != nil || len(ids) != 1 {
		t.Fatalf("parse: %v", err)
	}
	r, _ := recipientsOf([]Member{id.Member()})
	ct, _ := encrypt([]byte("x"), r)
	pt, err := decrypt(ct, ids[0])
	if err != nil || string(pt) != "x" {
		t.Fatal(err)
	}
}
