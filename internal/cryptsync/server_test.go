package cryptsync_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/noaahh/engram/internal/config"
	"github.com/noaahh/engram/internal/cryptsync"
	"github.com/noaahh/engram/internal/server"
	"github.com/noaahh/engram/internal/testutil/fakeqmd"
)

type node struct {
	vault, key string
}

func setupNode(t *testing.T, tmp, name string) node {
	t.Helper()
	n := node{vault: filepath.Join(tmp, name, "vault"), key: filepath.Join(tmp, name, "key.txt")}
	os.MkdirAll(n.vault, 0o755)
	if _, err := cryptsync.GenerateIdentity(n.key, name); err != nil {
		t.Fatal(err)
	}
	return n
}

func (n node) cfg(stub string) *config.Config {
	cfg := config.Defaults()
	cfg.Vault = n.vault
	cfg.QmdBin = stub
	cfg.QmdBackend = "cli"
	cfg.EmbedDebounce = 9999
	cfg.CryptSync = true
	cfg.CryptIdentity = n.key
	cfg.GitPullInterval = 0
	return &cfg
}

func (n node) crypt(stub string) *cryptsync.Crypt {
	return cryptsync.New(n.cfg(stub), &sync.Mutex{}, nil)
}

func member(t *testing.T, n node) cryptsync.Member {
	id, err := cryptsync.LoadIdentity(n.key)
	if err != nil {
		t.Fatal(err)
	}
	return id.Member()
}

// The memory tools work unchanged on top of encrypted sync: a save on one
// machine reaches the other through the background pull, the remote never
// sees the note, and memory_doctor reports the encrypted state.
func TestServerToolsSyncThroughTheEncryptedRemote(t *testing.T) {
	t.Parallel()
	tmp, _ := filepath.EvalSymlinks(t.TempDir())
	bare := filepath.Join(tmp, "remote.git")
	if out, err := exec.Command("git", "init", "-q", "--bare", "-b", "main", bare).CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	stub := fakeqmd.Stub(t, tmp, "qmd", "#!/bin/sh\nexit 0\n")
	a, b := setupNode(t, tmp, "alice"), setupNode(t, tmp, "bob")
	os.WriteFile(filepath.Join(a.vault, "AGENTS.md"), []byte("rules\n"), 0o644)
	if _, err := a.crypt(stub).Init(bare); err != nil {
		t.Fatal(err)
	}
	mb := member(t, b)
	if _, _, err := a.crypt(stub).Add(mb.Recipient, mb.Label); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.crypt(stub).Join(bare, false); err != nil {
		t.Fatal(err)
	}

	srvA := server.New(a.cfg(stub))
	t.Cleanup(srvA.Stop)
	cfgB := b.cfg(stub)
	cfgB.GitPullInterval = 0.2
	srvB := server.New(cfgB)
	t.Cleanup(srvB.Stop)
	srvB.Start(false)

	body := "---\ncreated: 2026-05-01\ncategories: [\"[[Home]]\"]\n---\n\nThe launch codename is Bluebird.\n"
	res, err := srvA.MemorySave("Notes/Launch plan.md", body, nil)
	if err != nil || strings.Contains(res, "WARNINGS") {
		t.Fatalf("%s %v", res, err)
	}
	deadline := time.Now().Add(10 * time.Second)
	target := filepath.Join(b.vault, "Notes", "Launch plan.md")
	for time.Now().Before(deadline) {
		if _, err := os.Stat(target); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	got, err := srvB.MemoryGet("Launch plan", 1, 100)
	if err != nil || !strings.Contains(got, "Bluebird") {
		t.Fatalf("bob did not receive the note: %v %s", err, got)
	}
	all, _ := exec.Command("git", "--git-dir", bare, "cat-file", "--batch-all-objects", "--batch").CombinedOutput()
	if strings.Contains(string(all), "Bluebird") || strings.Contains(string(all), "Launch plan") {
		t.Fatal("the remote holds the note in plaintext")
	}
	if _, err := srvA.MemoryAppendDaily("met with the team", nil); err != nil {
		t.Fatal(err)
	}
	doc, _ := srvA.MemoryDoctor(false)
	for _, want := range []string{"crypt sync: enabled", "crypt sync members (2): alice, bob", "0 file(s) waiting to be mirrored out", "last successful sync"} {
		if !strings.Contains(doc, want) {
			t.Fatalf("%q not in\n%s", want, doc)
		}
	}
	// A key problem shows in the write's warnings, and the write stays.
	os.Chmod(a.key, 0o644)
	res, err = srvA.MemorySave("Notes/Second.md", strings.Replace(body, "Bluebird", "Kestrel", 1), nil)
	if err != nil || !strings.Contains(res, "WARNINGS") || !strings.Contains(res, "chmod 600") {
		t.Fatalf("%s %v", res, err)
	}
	if _, err := os.Stat(filepath.Join(a.vault, "Notes", "Second.md")); err != nil {
		t.Fatal("the write was lost")
	}
	if doc, _ = srvA.MemoryDoctor(false); !strings.Contains(doc, "1 file(s) waiting") || !strings.Contains(doc, "chmod 600") {
		t.Fatal(doc)
	}
	os.Chmod(a.key, 0o600)
	doc, _ = srvA.MemoryDoctor(true)
	if !strings.Contains(doc, "0 file(s) waiting") || !strings.Contains(doc, "last successful sync") {
		t.Fatal(doc)
	}
	srvB.Stop()
}

func TestCryptAndGitSyncCannotBothBeSet(t *testing.T) {
	t.Parallel()
	_, err := config.Load(config.FromMap(map[string]string{
		"ENGRAM_VAULT": t.TempDir(), "ENGRAM_GIT_SYNC": "1", "ENGRAM_CRYPT_SYNC": "1",
	}), config.Overrides{})
	if err == nil || !strings.Contains(err.Error(), "cannot both be set") {
		t.Fatal(err)
	}
	vault := t.TempDir()
	_, err = config.Load(config.FromMap(map[string]string{
		"ENGRAM_VAULT": vault, "ENGRAM_CRYPT_SYNC": "1", "ENGRAM_CRYPT_DIR": filepath.Join(vault, "visible"),
	}), config.Overrides{})
	if err == nil || !strings.Contains(err.Error(), "starting with a dot") {
		t.Fatal(err)
	}
	cfg, err := config.Load(config.FromMap(map[string]string{
		"ENGRAM_VAULT": vault, "ENGRAM_CRYPT_SYNC": "1", "ENGRAM_CRYPT_IDENTITY": "/k/id.txt",
	}), config.Overrides{})
	if err != nil || !cfg.CryptSync || cfg.CryptIdentity != "/k/id.txt" || filepath.Base(cfg.CryptDir) != ".engram-crypt" {
		t.Fatalf("%+v %v", cfg, err)
	}
}
