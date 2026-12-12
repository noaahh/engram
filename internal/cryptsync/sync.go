// Package cryptsync syncs a plaintext vault through a git remote that holds
// only ciphertext.
//
// Each machine keeps its vault as ordinary files and, in a dot folder, an
// ordinary git repository of encrypted files. The note at path P is the
// file named by an HMAC of P, so git sees edits, deletions and two people
// creating one note as changes to one file and does the merging. A mirror
// step moves changes between the vault and that repository. See
// docs/encrypted-sync.md.
package cryptsync

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/noaahh/engram/internal/config"
	"github.com/noaahh/engram/internal/fsutil"
	"github.com/noaahh/engram/internal/gitsync"
	"github.com/noaahh/engram/internal/vaultsync"
)

// NotMemberError means this machine has no keyring copy it can read: it
// was never added, it was removed, or its identity file holds another key.
type NotMemberError struct{ Msg string }

func (e *NotMemberError) Error() string { return e.Msg }

// Crypt is the encrypted implementation of vaultsync.Syncer.
type Crypt struct {
	cfg       *config.Config
	vault     string
	dir       string
	branch    string
	vaultLock *sync.Mutex
	onChanged func()

	// Hook runs at the named steps of a sync ("mirror-out", "resolved",
	// "merge", "mirror-in", "push"); an error stops the sync there, as a
	// crash would. Tests use it.
	Hook func(step string) error

	mu       sync.Mutex
	lastSync string   // time of the last sync without error
	warnings []string // warnings and error of the last sync, repeated by doctor
	loop     gitsync.Loop
}

// New returns the encrypted syncer for cfg.
func New(cfg *config.Config, vaultLock *sync.Mutex, onPullChanged func()) *Crypt {
	cfg.Normalize()
	branch := cfg.GitBranch
	if branch == "" {
		branch = "main"
	}
	return &Crypt{cfg: cfg, vault: cfg.Vault, dir: cfg.CryptDir, branch: branch, vaultLock: vaultLock, onChanged: onPullChanged}
}

// Enabled reports whether encrypted sync is switched on.
func (c *Crypt) Enabled() bool { return c.cfg.CryptSync }

// Dir is the encrypted repository.
func (c *Crypt) Dir() string { return c.dir }

// abort carries an error out of the steps of a sync, which stop at the
// first one; every exported method recovers it with catch.
type abort struct{ err error }

func check(err error) {
	if err != nil {
		panic(abort{err})
	}
}

func catch(err *error) {
	if r := recover(); r != nil {
		a, ok := r.(abort)
		if !ok {
			panic(r)
		}
		*err = a.err
	}
}

func (c *Crypt) step(name string) {
	if c.Hook != nil {
		check(c.Hook(name))
	}
}

func stamp() string { return time.Now().UTC().Format("2006-01-02 15:04") + " UTC" }

// session is the state of one sync.
type session struct {
	c    *Crypt
	me   *Identity
	kr   *keyring
	idx  *index
	scan *scanResult
	res  *vaultsync.Result
	// mixed is set when a merge joins two sides with different newest
	// vault identities, so objects at the head may be under an older one.
	mixed bool
}

func (s *session) warn(format string, args ...any) {
	if w := fmt.Sprintf(format, args...); !slices.Contains(s.res.Warnings, w) {
		s.res.Warnings = append(s.res.Warnings, w)
	}
}

// open loads the identity, takes the repository lock and finishes what an
// interrupted sync left: it aborts a merge engram started, drops
// uncommitted changes (they are rebuilt from the vault and the index) and
// mirrors in what the index has not seen. The caller holds the vault lock
// and calls the returned function when done.
func (c *Crypt) open(res *vaultsync.Result) (*session, func()) {
	me, err := LoadIdentity(c.cfg.CryptIdentity)
	check(err)
	if !fsutil.Exists(c.gitDir()) {
		check(fmt.Errorf("encrypted sync is not set up in %s; run `engram crypt init` or `engram crypt join`", c.dir))
	}
	unlock := c.lock()
	opened := false
	defer func() {
		if !opened {
			unlock()
		}
	}()
	s := &session{c: c, me: me, res: res, idx: c.loadIndex()}
	if merging := fsutil.Exists(c.gitDir() + "/MERGE_HEAD"); merging && !fsutil.Exists(c.markerPath()) {
		check(fmt.Errorf("a git merge that engram did not start is in progress in %s; sync waits until it is committed or aborted", c.dir))
	} else if merging {
		c.must("merge", "--abort")
	}
	// Lock files a killed git command left behind; engram's own lock
	// keeps every other engram process out.
	for _, f := range []string{"index.lock", "HEAD.lock", "ORIG_HEAD.lock", "packed-refs.lock", "refs/heads/" + c.branch + ".lock", c.remoteRef() + ".lock"} {
		os.Remove(filepath.Join(c.gitDir(), f))
	}
	if c.head() != "" {
		os.Remove(c.markerPath())
		c.must("reset", "-q", "--hard")
		c.must("clean", "-qfd")
	}
	// Without a local keyring copy, the remote decides: this machine may
	// have been added (back) since, and its own commits may be under an
	// older vault identity.
	cipher, _ := os.ReadFile(c.dir + "/" + memberPath(me.Recipient()))
	if s.addKeyring(cipher) == nil {
		s.mixed = true
		remote := c.fetch()
		cipher, err := c.git("cat-file", "blob", remote+":"+memberPath(me.Recipient()))
		if remote == "" || err != nil || s.addKeyring([]byte(cipher)) == nil {
			check(&NotMemberError{Msg: fmt.Sprintf("this machine (%s) has no keyring copy in the encrypted repository, locally or on the remote: "+
				"it is not a member yet, it was removed, or %s holds another key than the one a member added; a member adds this key with: engram crypt add %s %s",
				me.Label, c.cfg.CryptIdentity, me.Recipient(), me.Label)})
		}
	}
	s.scan, err = scanVault(c.vault)
	check(err)
	if s.idx.Head != c.head() || len(s.idx.Retry) > 0 {
		s.mirrorIn(s.idx.Head)
	}
	opened = true
	return s, unlock
}

// addKeyring decrypts a keyring copy of this machine, adds it to the
// keyring the session knows and returns it; nil if it cannot.
func (s *session) addKeyring(cipher []byte) *keyring {
	plain, err := decrypt(cipher, s.me.age)
	if err != nil {
		return nil
	}
	_, kr, err := unpackMember(plain)
	if err != nil {
		return nil
	}
	if s.kr == nil {
		s.kr = &keyring{nameKey: kr.nameKey}
	}
	s.kr.union(kr)
	return kr
}

// commit stages the work tree and commits it when anything changed.
func (s *session) commit() {
	s.c.must("add", "-A", ".")
	if _, err := s.c.git("diff", "--cached", "--quiet"); err != nil {
		s.c.must("commit", "-q", "--no-verify", "-m", "sync")
	}
}

// run is one sync: mirror out, fetch and merge, mirror in, refresh the
// keyring files, mirror out what the merge produced, push; all again when
// the push is rejected. admin, if set, changes the members after the first
// merge, so it works on the latest state.
func (c *Crypt) run(admin func(*session)) (res vaultsync.Result, err error) {
	defer func() {
		c.mu.Lock()
		if c.warnings = slices.Clone(res.Warnings); err != nil {
			c.warnings = append(c.warnings, "encrypted sync: "+Redact(err.Error()))
		} else {
			c.lastSync = stamp()
		}
		c.mu.Unlock()
	}()
	defer catch(&err)
	s, unlock := c.open(&res)
	defer unlock()
	for attempt := 1; ; attempt++ {
		if !c.cfg.ReadOnly {
			s.mirrorOut()
		}
		c.step("mirror-out")
		m0, remote := c.head(), c.fetch()
		if remote != "" {
			s.merge(remote)
		}
		c.step("merge")
		s.mirrorIn(m0)
		c.step("mirror-in")
		if c.cfg.ReadOnly {
			return res, nil
		}
		s.refresh(false)
		if admin != nil {
			admin(s)
			s.commit()
			admin = nil
		}
		s.mirrorOut()
		if c.head() == remote {
			return res, nil
		}
		c.step("push")
		if _, err := c.git("push", "-q", c.cfg.GitRemote, "HEAD:refs/heads/"+c.branch); err == nil {
			res.Pushed = true
			return res, nil
		} else if attempt == 3 {
			return res, fmt.Errorf("push rejected three times, will retry on the next sync: %v", err)
		}
	}
}

// merge merges the fetched remote head. For objects, a change beats a
// deletion; when both sides changed a note, the remote version stays and
// the local one goes into the vault as a conflict copy, unless the texts
// are equal. For keyring files, a deletion wins (removal wins); refresh
// joins two changes into one keyring.
func (s *session) merge(remote string) {
	c := s.c
	if _, err := c.git("merge-base", "--is-ancestor", remote, "HEAD"); err == nil {
		return
	}
	// Stop before merging a removal of this machine, so a later re-add
	// merges cleanly. The remote's copy may hold a newer identity.
	cipher, err := c.git("cat-file", "blob", remote+":"+memberPath(s.me.Recipient()))
	if err != nil {
		check(&NotMemberError{Msg: fmt.Sprintf("this machine (%s) was removed from the vault: the remote holds no keyring copy for it. "+
			"Its files stay in the vault and nothing more is synced until a member adds it back with: engram crypt add %s %s",
			s.me.Label, s.me.Recipient(), s.me.Label)})
	}
	mine := s.kr.newest().Recipient().String()
	if kr := s.addKeyring([]byte(cipher)); kr == nil || kr.newest().Recipient().String() != mine {
		s.mixed = true
	}
	check(os.WriteFile(c.markerPath(), []byte(remote+"\n"), 0o600))
	if _, err := c.git("merge", "-q", "--no-verify", "-m", "sync", remote); err != nil {
		unmerged := c.must("ls-files", "-u", "-z")
		if unmerged == "" {
			c.git("merge", "--abort")
			check(err)
		}
		s.resolve(unmerged)
		c.step("resolved")
		c.must("commit", "-q", "--no-verify", "-m", "sync")
	}
	os.Remove(c.markerPath())
	cipher2, _ := os.ReadFile(c.dir + "/" + memberPath(s.me.Recipient()))
	s.addKeyring(cipher2)
}

func (s *session) resolve(unmerged string) {
	stages := map[string][4]string{}
	for _, rec := range strings.Split(strings.TrimSuffix(unmerged, "\x00"), "\x00") {
		meta, p, _ := strings.Cut(rec, "\t")
		f := strings.Fields(meta)
		st := stages[p]
		st[f[2][0]-'0'] = f[1]
		stages[p] = st
	}
	for p, st := range stages {
		keep := "--theirs"
		if !strings.HasPrefix(p, "keys/") {
			keep = s.pick(p, st[1], st[2], st[3])
		} else if st[2] == "" || st[3] == "" {
			keep = "rm" // a removal wins; refresh joins two changed keyrings
		}
		if keep == "rm" {
			s.c.must("rm", "-q", "-f", "--", p)
		} else {
			s.c.must("checkout", keep, "--", p)
			s.c.must("add", "--", p)
		}
	}
}

// pick decides an object changed on both sides, or changed on one and
// deleted on the other, against the base. A side whose text equals the
// base did not change it (a re-encryption is no change) and a change
// beats a deletion. When both changed the text, the remote version stays
// and the local one becomes a conflict copy.
func (s *session) pick(obj, base, ours, theirs string) string {
	open := func(sha string) (string, []byte, bool) {
		if sha == "" {
			return "", nil, false
		}
		cipher, _ := s.c.git("cat-file", "blob", sha)
		p, text, err := s.openObject(obj, []byte(cipher))
		return p, text, err == nil
	}
	_, b, bok := open(base)
	p, o, ook := open(ours)
	_, t, tok := open(theirs)
	switch {
	case ours == "" || theirs == "":
		if bok && (ook && bytes.Equal(o, b) || tok && bytes.Equal(t, b)) {
			return "rm"
		} else if theirs == "" {
			return "--ours"
		}
	case bok && tok && bytes.Equal(t, b):
		return "--ours"
	case !ook:
		s.warn("conflict on %s: the local version cannot be read; it stays in the history", obj)
	case !(tok && bytes.Equal(o, t)) && !(bok && bytes.Equal(o, b)):
		s.conflictCopy(p, o)
	}
	return "--theirs"
}

func (s *session) conflictCopy(p string, content []byte) {
	cp, err := gitsync.WriteConflictCopy(s.c.vault, s.diskPath(p), content)
	if err != nil {
		s.warn("conflict on %s: the other version could not be saved (%v); `engram crypt log` finds it", p, err)
		return
	}
	s.res.Conflicts = append(s.res.Conflicts, vaultsync.ConflictRecord{Path: p, ConflictCopy: cp, At: stamp()})
	s.warn("encrypted sync conflict on %s; kept the remote version and saved the other as %s", p, cp)
	s.res.Changed = true
}

// openObject decrypts an object and checks that its name is the HMAC of
// the path inside it.
func (s *session) openObject(obj string, cipher []byte) (string, []byte, error) {
	plain, err := decrypt(cipher, s.kr.identities()...)
	if err != nil {
		return "", nil, err
	}
	p, content, err := unpackObject(plain)
	if err == nil && s.kr.objectPath(p) != obj {
		err = fmt.Errorf("its name does not match the path %q inside it", p)
	}
	return p, content, err
}

// Syncer interface ---------------------------------------------------------

// sync runs a sync for the server, which holds the vault lock, and turns an
// error into a warning.
func (c *Crypt) sync() vaultsync.Result {
	res, err := c.run(nil)
	if err != nil {
		res.Warnings = append(res.Warnings, "encrypted sync: "+Redact(err.Error()))
	}
	if res.Changed && c.onChanged != nil {
		c.onChanged()
	}
	return res
}

// Pull takes the vault lock and syncs.
func (c *Crypt) Pull(string) vaultsync.Result {
	if !c.Enabled() {
		return vaultsync.Result{}
	}
	c.vaultLock.Lock()
	defer c.vaultLock.Unlock()
	return c.sync()
}

// PullLocked syncs before a write; the caller holds the vault lock.
func (c *Crypt) PullLocked(string) vaultsync.Result { return c.sync() }

// CommitAndPushLocked syncs after a write; the caller holds the vault lock.
func (c *Crypt) CommitAndPushLocked([]string, string) vaultsync.Result { return c.sync() }

// PushPending does nothing: every sync pushes what is pending.
func (c *Crypt) PushPending() (bool, string) { return false, "" }

// Start begins background syncing when an interval is set.
func (c *Crypt) Start() {
	if c.Enabled() && c.cfg.GitPullInterval > 0 {
		c.loop.Start(time.Duration(c.cfg.GitPullInterval*float64(time.Second)), func() {
			defer func() {
				if r := recover(); r != nil {
					c.mu.Lock()
					c.warnings = []string{fmt.Sprintf("encrypted sync: periodic sync failed: %v", r)}
					c.mu.Unlock()
				}
			}()
			c.Pull("periodic")
		})
	}
}

// Stop ends background syncing, waiting up to two seconds for a sync.
func (c *Crypt) Stop() { c.loop.Stop() }

// DoctorLines reports the encryption state, the files waiting to be
// mirrored out, the members, and the last sync's warnings and error, such
// as files it skipped. With fix it syncs first.
func (c *Crypt) DoctorLines(fix bool) []string {
	if !c.Enabled() {
		return []string{"crypt sync: disabled"}
	}
	if fix {
		c.Pull("doctor")
	}
	lines := []string{fmt.Sprintf("crypt sync: enabled, repository=%s, branch=%s, pull_interval=%gs", c.dir, c.branch, c.cfg.GitPullInterval)}
	if sr, err := scanVault(c.vault); err == nil && fsutil.Exists(c.gitDir()) {
		changed, gone := c.loadIndex().pending(sr)
		lines = append(lines, fmt.Sprintf("crypt sync: %d file(s) waiting to be mirrored out", len(changed)+len(gone)))
	}
	if ms, err := c.Members(); err != nil {
		lines = append(lines, "WARNING: crypt sync cannot run: "+Redact(err.Error()))
	} else {
		names := make([]string, len(ms))
		for i, m := range ms {
			names[i] = m.Label
		}
		lines = append(lines, fmt.Sprintf("crypt sync members (%d): %s", len(ms), strings.Join(names, ", ")))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lastSync != "" {
		lines = append(lines, "crypt sync: last successful sync at "+c.lastSync)
	}
	for _, w := range c.warnings {
		lines = append(lines, "WARNING: "+w)
	}
	return lines
}
