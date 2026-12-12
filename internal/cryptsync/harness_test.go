package cryptsync

import (
	"errors"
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
	// Keep the developer's git configuration out of the test repositories.
	os.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	os.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	if step := os.Getenv("ENGRAM_TEST_CRASH_AT"); step != "" {
		os.Exit(crashChild(step))
	}
	os.Exit(m.Run())
}

// crashChild syncs the machine named by the environment and exits the
// process at step, as a kill would.
func crashChild(step string) int {
	cfg := config.Defaults()
	cfg.Vault = os.Getenv("ENGRAM_TEST_VAULT")
	cfg.CryptSync = true
	cfg.CryptIdentity = os.Getenv("ENGRAM_TEST_IDENTITY")
	c := New(&cfg, &sync.Mutex{}, nil)
	c.Hook = func(s string) error {
		if s == step {
			os.Exit(3)
		}
		return nil
	}
	if _, err := c.Sync(); err != nil {
		os.Stderr.WriteString(err.Error())
		return 1
	}
	return 0
}

// team is a temporary bare remote and the machines that sync through it.
type team struct {
	t    testing.TB
	tmp  string
	bare string
}

type machine struct {
	name   string
	vault  string
	idPath string
	c      *Crypt
}

func newTeam(t testing.TB) *team {
	t.Helper()
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tm := &team{t: t, tmp: tmp, bare: filepath.Join(tmp, "remote.git")}
	gitT(t, "", "init", "-q", "--bare", "-b", "main", tm.bare)
	return tm
}

func gitT(t testing.TB, dir string, args ...string) string {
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

// newMachine makes a vault and an identity, not yet connected.
func (tm *team) newMachine(name string) *machine {
	tm.t.Helper()
	m := &machine{name: name, vault: filepath.Join(tm.tmp, name, "vault"), idPath: filepath.Join(tm.tmp, name, "key.txt")}
	if err := os.MkdirAll(m.vault, 0o755); err != nil {
		tm.t.Fatal(err)
	}
	if _, err := GenerateIdentity(m.idPath, name); err != nil {
		tm.t.Fatal(err)
	}
	m.reload(false)
	return m
}

// reload gives the machine a fresh Crypt, as a restarted process has.
func (m *machine) reload(readOnly bool) {
	cfg := config.Defaults()
	cfg.Vault = m.vault
	cfg.CryptSync = true
	cfg.CryptIdentity = m.idPath
	cfg.GitPullInterval = 0
	cfg.ReadOnly = readOnly
	m.c = New(&cfg, &sync.Mutex{}, nil)
}

func (m *machine) id(t testing.TB) *Identity {
	id, err := LoadIdentity(m.idPath)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// founder initialises the vault with files.
func (tm *team) founder(name string, files map[string]string) *machine {
	tm.t.Helper()
	m := tm.newMachine(name)
	for p, s := range files {
		m.write(tm.t, p, s)
	}
	if _, err := m.c.Init(tm.bare); err != nil {
		tm.t.Fatal(err)
	}
	return m
}

// join has by add a new machine and joins it.
func (tm *team) join(by *machine, name string) *machine {
	tm.t.Helper()
	m := tm.newMachine(name)
	id := m.id(tm.t)
	if _, _, err := by.c.Add(id.Recipient(), id.Label); err != nil {
		tm.t.Fatal(err)
	}
	if _, _, err := m.c.Join(tm.bare, false); err != nil {
		tm.t.Fatal(err)
	}
	return m
}

func (m *machine) path(p string) string { return filepath.Join(m.vault, filepath.FromSlash(p)) }

func (m *machine) write(t testing.TB, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(m.path(p)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.path(p), []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (m *machine) read(p string) string {
	b, err := os.ReadFile(m.path(p))
	if err != nil {
		return "<missing>"
	}
	return string(b)
}

func (m *machine) sync(t testing.TB) vaultsync.Result {
	t.Helper()
	res, err := m.c.Sync()
	if err != nil {
		t.Fatalf("%s sync: %v", m.name, err)
	}
	return res
}

// files lists the vault's content outside dot folders.
func (m *machine) files(t testing.TB) map[string]string {
	t.Helper()
	sr, err := scanVault(m.vault)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for p, f := range sr.files {
		out[p] = m.read(f.disk)
	}
	return out
}

// keyring is the machine's current keyring.
func (m *machine) keyring(t testing.TB) *keyring {
	t.Helper()
	var kr *keyring
	if err := m.c.read(func(s *session) { kr = s.kr }); err != nil {
		t.Fatal(err)
	}
	return kr
}

// remoteFiles decrypts the remote branch head with kr.
func (tm *team) remoteFiles(t testing.TB, kr *keyring) map[string]string {
	t.Helper()
	out := map[string]string{}
	list := gitT(t, tm.bare, "ls-tree", "-r", "--name-only", "main", "--", "o")
	for _, obj := range strings.Fields(list) {
		cipher := gitBytes(t, tm.bare, "cat-file", "blob", "main:"+obj)
		plain, err := decrypt(cipher, kr.identities()...)
		if err != nil {
			t.Fatalf("remote object %s: %v", obj, err)
		}
		p, content, err := unpackObject(plain)
		if err != nil || kr.objectPath(p) != obj {
			t.Fatalf("remote object %s: %v", obj, err)
		}
		out[p] = string(content)
	}
	return out
}

func gitBytes(t testing.TB, dir string, args ...string) []byte {
	t.Helper()
	out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).Output()
	if err != nil {
		t.Fatalf("git %v: %v", args, err)
	}
	return out
}

func keys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// conflictCopies returns the contents of the conflict copies of p.
func conflictCopies(files map[string]string, p string) []string {
	ext := filepath.Ext(p)
	prefix := strings.TrimSuffix(p, ext) + ".conflict-"
	var out []string
	for _, k := range keys(files) {
		if strings.HasPrefix(k, prefix) && strings.HasSuffix(k, ext) {
			out = append(out, files[k])
		}
	}
	return out
}

func sameFiles(t testing.TB, what string, a, b map[string]string) {
	t.Helper()
	if strings.Join(keys(a), "\n") != strings.Join(keys(b), "\n") {
		t.Fatalf("%s: different files\n%v\n%v", what, keys(a), keys(b))
	}
	for k := range a {
		if a[k] != b[k] {
			t.Fatalf("%s: %s differs: %q vs %q", what, k, a[k], b[k])
		}
	}
}

func errorIs[T error](err error) bool {
	var target T
	return errors.As(err, &target)
}

// caseInsensitive probes whether dir's file system folds case.
func caseInsensitive(t testing.TB, dir string) bool {
	p := filepath.Join(dir, "CaseProbe")
	os.WriteFile(p, nil, 0o644)
	defer os.Remove(p)
	_, err := os.Stat(filepath.Join(dir, "caseprobe"))
	return err == nil
}

func removeFile(t testing.TB, m *machine, p string) {
	t.Helper()
	if err := os.Remove(m.path(p)); err != nil {
		t.Fatal(err)
	}
}

func renameFile(t testing.TB, m *machine, from, to string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(m.path(to)), 0o755)
	if err := os.Rename(m.path(from), m.path(to)); err != nil {
		t.Fatal(err)
	}
}

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}
