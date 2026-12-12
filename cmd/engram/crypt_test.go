package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The key and member workflow end to end through the command line, with
// three machines on one temporary remote.
func TestCryptCommandsWalkThroughTheMemberWorkflow(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	tmp, _ := filepath.EvalSymlinks(t.TempDir())
	bare := filepath.Join(tmp, "remote.git")
	if out, err := exec.Command("git", "init", "-q", "--bare", "-b", "main", bare).CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	env := func(name string) map[string]string {
		vault := filepath.Join(tmp, name, "vault")
		os.MkdirAll(vault, 0o755)
		return map[string]string{"ENGRAM_VAULT": vault, "ENGRAM_CRYPT_IDENTITY": filepath.Join(tmp, name, "id.txt")}
	}
	alice, bob, carol := env("alice"), env("bob"), env("carol")
	cli := func(e map[string]string, args ...string) (string, string, int) {
		return runCLI(append([]string{"crypt"}, args...), e)
	}
	addCmd := regexp.MustCompile(`engram crypt add (age1pq1\S+) (\S+)`)
	keygen := func(e map[string]string, label string) []string {
		out, errOut, code := cli(e, "keygen", "--label", label)
		m := addCmd.FindStringSubmatch(out)
		if code != 0 || m == nil {
			t.Fatalf("keygen: %d %s %s", code, out, errOut)
		}
		return m[1:]
	}

	keygen(alice, "alice")
	os.WriteFile(filepath.Join(alice["ENGRAM_VAULT"], "Hello.md"), []byte("hello\n"), 0o644)
	if out, errOut, code := cli(alice, "init", "--remote", bare); code != 0 || !strings.Contains(out, "ENGRAM_CRYPT_SYNC=1") {
		t.Fatalf("init: %d %s %s", code, out, errOut)
	}
	bobKey := keygen(bob, "bob")
	if _, errOut, code := cli(bob, "join", "--remote", bare); code != 1 || !strings.Contains(errOut, "not a member yet") ||
		!strings.Contains(errOut, "engram crypt add "+bobKey[0]) {
		t.Fatalf("stranger join: %d %s", code, errOut)
	}
	if out, errOut, code := cli(alice, "add", bobKey[0], bobKey[1]); code != 0 || !strings.Contains(out, "Added bob") ||
		!strings.Contains(out, "can read every note") {
		t.Fatalf("add: %d %s %s", code, out, errOut)
	}
	// Bob has a file already: join lists it and wants the flag.
	os.WriteFile(filepath.Join(bob["ENGRAM_VAULT"], "BobPreExisting.md"), []byte("pre\n"), 0o644)
	out, errOut, code := cli(bob, "join", "--remote", bare)
	if code != 1 || !strings.Contains(out, "BobPreExisting.md") || !strings.Contains(errOut, "--publish-existing") {
		t.Fatalf("join non-empty without flag: %d %s / %s", code, out, errOut)
	}
	if out, errOut, code = cli(bob, "join", "--remote", bare, "--publish-existing"); code != 0 ||
		!strings.Contains(out, "alice") || !strings.Contains(out, "bob") {
		t.Fatalf("join: %d %s %s", code, out, errOut)
	}
	if b, _ := os.ReadFile(filepath.Join(bob["ENGRAM_VAULT"], "Hello.md")); string(b) != "hello\n" {
		t.Fatal("vault not decrypted")
	}
	if _, errOut, code = cli(alice, "sync"); code != 0 {
		t.Fatalf("alice sync: %d %s", code, errOut)
	}
	if b, _ := os.ReadFile(filepath.Join(alice["ENGRAM_VAULT"], "BobPreExisting.md")); string(b) != "pre\n" {
		t.Fatal("bob's existing file did not reach alice")
	}

	carolKey := keygen(carol, "carol")
	cli(alice, "add", carolKey[0], carolKey[1])
	if out, errOut, code = cli(carol, "join", "--remote", bare); code != 0 {
		t.Fatalf("carol join: %d %s %s", code, out, errOut)
	}
	members, _, _ := cli(bob, "members")
	if !strings.Contains(members, "2 members") {
		// bob has not synced since carol was added
		t.Fatalf("members before sync:\n%s", members)
	}
	cli(bob, "sync")
	if members, _, _ = cli(bob, "members"); !strings.Contains(members, "3 members") || !strings.Contains(members, "carol") {
		t.Fatalf("members:\n%s", members)
	}
	if out, errOut, code = cli(alice, "remove", "carol"); code != 0 || !strings.Contains(out, "keeps everything they already synced") ||
		!strings.Contains(out, "revoke their access") {
		t.Fatalf("remove: %d %s %s", code, out, errOut)
	}
	if _, errOut, code = cli(alice, "remove", "alice"); code != 1 || !strings.Contains(errOut, "own key") {
		t.Fatalf("self removal: %d %s", code, errOut)
	}
	if _, errOut, code = cli(alice, "remove", "nobody"); code != 1 || !strings.Contains(errOut, "no member") {
		t.Fatalf("unknown member: %d %s", code, errOut)
	}
	if _, errOut, code = cli(carol, "sync"); code != 1 || !strings.Contains(errOut, "removed") {
		t.Fatalf("removed member still syncs: %d %s", code, errOut)
	}
	if out, errOut, code = cli(alice, "reencrypt"); code != 0 {
		t.Fatalf("reencrypt: %d %s %s", code, out, errOut)
	}
	os.WriteFile(filepath.Join(alice["ENGRAM_VAULT"], "Hello.md"), []byte("hello v2\n"), 0o644)
	cli(alice, "sync")
	out, _, code = cli(alice, "log", "Hello.md")
	revs := strings.Fields(out)
	// The removal re-encrypted every note, which counts as a change too.
	if code != 0 || len(revs) != 6 || revs[1] != "changed" || revs[5] != "created" {
		t.Fatalf("log: %d %q", code, out)
	}
	if out, errOut, code = cli(alice, "show", revs[4], "Hello.md"); code != 0 || out != "hello\n" {
		t.Fatalf("show: %d %q %s", code, out, errOut)
	}
	if out, _, code = cli(alice, "whoami"); code != 0 || !strings.Contains(out, "label: alice") || !strings.Contains(out, "age1pq1") {
		t.Fatalf("whoami: %s", out)
	}
	doctor, _, _ := runCLI([]string{"doctor"}, map[string]string{
		"ENGRAM_VAULT": bob["ENGRAM_VAULT"], "ENGRAM_CRYPT_IDENTITY": bob["ENGRAM_CRYPT_IDENTITY"], "ENGRAM_CRYPT_SYNC": "1",
		"ENGRAM_QMD_BIN": "/nonexistent/qmd", "ENGRAM_QMD_BACKEND": "cli",
	})
	if !strings.Contains(doctor, "crypt sync members (3)") {
		t.Fatalf("doctor:\n%s", doctor)
	}
	if _, _, code = cli(alice, "bogus"); code != 2 {
		t.Fatal("unknown command accepted")
	}
	for _, cmd := range [][]string{
		{"sync", "--publish-existing"},
		{"members", "--remote", bare},
		{"add", "--label", "x", bobKey[0], "bob"},
		{"sync", "--accept", "x"},
		{"show", "HEAD"},
		{"log"},
	} {
		if _, _, code = cli(alice, cmd...); code != 2 {
			t.Fatalf("expected exit 2 for %v, got %d", cmd, code)
		}
	}
}
