package cryptsync

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/noaahh/engram/internal/config"
	"github.com/noaahh/engram/internal/vaultsync"
)

func TestMain(m *testing.M) {
	// Keep the developer's git configuration (signing, hooks, templates,
	// identity) out of the test repositories.
	os.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	os.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	if step := os.Getenv("ENGRAM_CRYPT_CRASH_AT"); step != "" {
		os.Exit(crashChild(step))
	}
	os.Exit(m.Run())
}

// team is a temporary bare remote and the machines that sync through it.
type team struct {
	t    *testing.T
	tmp  string
	bare string
}

type machine struct {
	name   string
	vault  string
	idPath string
	cfg    *config.Config
	c      *Crypt
	mu     *sync.Mutex
}

func newTeam(t *testing.T) *team {
	t.Helper()
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tm := &team{t: t, tmp: tmp, bare: filepath.Join(tmp, "remote.git")}
	runGit(t, "", "init", "-q", "--bare", "-b", "main", tm.bare)
	return tm
}

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	if dir != "" {
		args = append([]string{"-C", dir}, args...)
	}
	out, err := exec.Command("git", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// newMachine makes a vault and an identity for name, not yet connected.
func (tm *team) newMachine(name string) *machine {
	tm.t.Helper()
	vault := filepath.Join(tm.tmp, name, "vault")
	if err := os.MkdirAll(vault, 0o755); err != nil {
		tm.t.Fatal(err)
	}
	idPath := filepath.Join(tm.tmp, name, "key", "identity.txt")
	if !fileExists(idPath) {
		if _, err := GenerateIdentity(idPath, name); err != nil {
			tm.t.Fatal(err)
		}
	}
	m := &machine{name: name, vault: vault, idPath: idPath}
	m.reload()
	return m
}

// reload gives the machine a fresh Crypt, as a restarted process would have.
func (m *machine) reload() {
	cfg := config.Defaults()
	cfg.Vault = m.vault
	cfg.CryptSync = true
	cfg.CryptIdentity = m.idPath
	cfg.GitPullInterval = 0
	cfg.Normalize()
	m.cfg = &cfg
	m.mu = &sync.Mutex{}
	m.c = New(m.cfg, m.mu, nil)
}

func fileExists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

func (m *machine) member(t *testing.T) Member {
	t.Helper()
	id, err := LoadIdentity(m.idPath)
	if err != nil {
		t.Fatal(err)
	}
	return id.Member()
}

// founder makes a machine that initialises the vault with the given files.
func (tm *team) founder(name string, files map[string]string) *machine {
	tm.t.Helper()
	m := tm.newMachine(name)
	for p, s := range files {
		m.write(p, s)
	}
	if _, err := m.c.Init(tm.bare); err != nil {
		tm.t.Fatalf("init: %v", err)
	}
	return m
}

// join adds a new machine through an existing member and joins it.
func (tm *team) join(by *machine, name string) *machine {
	tm.t.Helper()
	m := tm.newMachine(name)
	by.add(tm.t, m)
	tm.joinExisting(m)
	return m
}

// add makes m add other as a member.
func (m *machine) add(t *testing.T, other *machine) {
	t.Helper()
	me := other.member(t)
	if _, _, err := m.c.Add(me.Recipient, me.Label); err != nil {
		t.Fatalf("%s adds %s: %v", m.name, other.name, err)
	}
}

// joinExisting joins a machine that a member already added.
func (tm *team) joinExisting(m *machine) {
	tm.t.Helper()
	if _, _, err := m.c.Join(tm.bare, true); err != nil {
		tm.t.Fatalf("join %s: %v", m.name, err)
	}
}

// pair is alice, who founded a vault with one note, and bob, who joined.
func (tm *team) pair() (*machine, *machine) {
	alice := tm.founder("alice", map[string]string{"Notes/Shared.md": note("shared")})
	bob := tm.join(alice, "bob")
	if _, err := alice.c.Sync(); err != nil {
		tm.t.Fatal(err)
	}
	return alice, bob
}

func note(body string) string {
	return "---\ncreated: 2026-01-01\ncategories: [\"[[Home]]\"]\n---\n\n" + body + "\n"
}

func (m *machine) write(rel, text string) {
	p := filepath.Join(m.vault, filepath.FromSlash(rel))
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		panic(err)
	}
}

func (m *machine) read(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(m.vault, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (m *machine) remove(rel string) {
	os.Remove(filepath.Join(m.vault, filepath.FromSlash(rel)))
}

func (m *machine) rename(from, to string) {
	dst := filepath.Join(m.vault, filepath.FromSlash(to))
	os.MkdirAll(filepath.Dir(dst), 0o755)
	if err := os.Rename(filepath.Join(m.vault, filepath.FromSlash(from)), dst); err != nil {
		panic(err)
	}
}

// files is the synced part of the vault: every file outside dot folders.
func (m *machine) files() map[string]string {
	out := map[string]string{}
	filepath.WalkDir(m.vault, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if strings.HasPrefix(d.Name(), ".") && p != m.vault {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type().IsRegular() {
			rel, _ := filepath.Rel(m.vault, p)
			b, _ := os.ReadFile(p)
			out[filepath.ToSlash(rel)] = string(b)
		}
		return nil
	})
	return out
}

func (m *machine) sync(t *testing.T) vaultsync.Result {
	t.Helper()
	res, err := m.c.Sync()
	if err != nil {
		t.Fatalf("%s sync: %v", m.name, err)
	}
	return res
}

func (m *machine) pending(t *testing.T) int {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.c.StatusLocked().Pending
}

func (tm *team) head() string { return runGit(tm.t, "", "--git-dir", tm.bare, "rev-parse", "main") }

func (tm *team) commits() int {
	out := runGit(tm.t, "", "--git-dir", tm.bare, "rev-list", "--count", "main")
	var n int
	fmt.Sscan(out, &n)
	return n
}

func sameFiles(t *testing.T, ms ...*machine) {
	t.Helper()
	first := ms[0].files()
	for _, m := range ms[1:] {
		got := m.files()
		if !mapsEqual(first, got) {
			t.Fatalf("%s and %s differ:\n%s\n---\n%s", ms[0].name, m.name, dump(first), dump(got))
		}
	}
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

func dump(m map[string]string) string {
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "%s: %q\n", k, m[k])
	}
	return b.String()
}

func contains(t *testing.T, haystack string, needles ...string) {
	t.Helper()
	for _, n := range needles {
		if !strings.Contains(haystack, n) {
			t.Fatalf("%q not in:\n%s", n, haystack)
		}
	}
}

func anyContains(list []string, s string) bool {
	for _, x := range list {
		if strings.Contains(x, s) {
			return true
		}
	}
	return false
}

// crashChild runs one sync in a child process and exits the moment the
// named step is reached, without running any deferred cleanup: as close to
// a kill as a test can get.
func crashChild(step string) int {
	cfg := config.Defaults()
	cfg.Vault = os.Getenv("ENGRAM_CRYPT_VAULT")
	cfg.CryptSync = true
	cfg.CryptIdentity = os.Getenv("ENGRAM_CRYPT_IDENTITY")
	cfg.GitPullInterval = 0
	cfg.Normalize()
	c := New(&cfg, &sync.Mutex{}, nil)
	c.Hook = func(s string) error {
		if s == step {
			os.Exit(75)
		}
		return nil
	}
	var err error
	switch os.Getenv("ENGRAM_CRYPT_OP") {
	case "add":
		r, l, _ := strings.Cut(os.Getenv("ENGRAM_CRYPT_ARG"), " ")
		_, _, err = c.Add(r, l)
	case "remove":
		_, _, err = c.Remove(os.Getenv("ENGRAM_CRYPT_ARG"))
	case "reencrypt":
		_, err = c.Reencrypt()
	default:
		_, err = c.Sync()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

// crash runs an operation on m in a child process that dies at step.
func (m *machine) crash(t *testing.T, step, op, arg string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), "ENGRAM_CRYPT_CRASH_AT="+step, "ENGRAM_CRYPT_VAULT="+m.vault,
		"ENGRAM_CRYPT_IDENTITY="+m.idPath, "ENGRAM_CRYPT_OP="+op, "ENGRAM_CRYPT_ARG="+arg)
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 75 {
		t.Fatalf("child did not stop at %s: %v\n%s", step, err, out)
	}
	m.reload()
}

// rollback moves the remote branch back to commit, as a host restoring a
// backup or a force push would.
func (tm *team) rollback(commit string) {
	tm.t.Helper()
	runGit(tm.t, "", "--git-dir", tm.bare, "update-ref", "refs/heads/main", commit)
}

func doctor(m *machine) string { return strings.Join(m.c.DoctorLines(false), "\n") }
