package cryptsync

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"filippo.io/age"

	"github.com/noaahh/engram/internal/fsutil"
	"github.com/noaahh/engram/internal/vaultsync"
)

// ErrNonEmptyVault stops a join into a vault that already holds files.
var ErrNonEmptyVault = errors.New("the vault folder is not empty; pass --publish-existing to merge its files with the shared vault")

// Sync runs one sync.
func (c *Crypt) Sync() (vaultsync.Result, error) {
	c.vaultLock.Lock()
	defer c.vaultLock.Unlock()
	return c.run(nil)
}

// setUp creates the encrypted repository, fetches and returns the remote
// head, "" for an empty remote. If f stops, it removes what it created.
func (c *Crypt) setUp(url string, f func(remote string)) (err error) {
	if fsutil.Exists(c.gitDir()) {
		return fmt.Errorf("encrypted sync is already set up in %s", c.dir)
	}
	created := !fsutil.Exists(c.dir)
	defer func() {
		if err != nil && created {
			os.RemoveAll(c.dir)
		} else if err != nil {
			os.RemoveAll(c.gitDir())
		}
	}()
	defer catch(&err)
	c.create(url)
	f(c.fetch())
	return nil
}

// Init creates the encrypted vault on an empty remote with this machine as
// its only member and publishes the vault's files.
func (c *Crypt) Init(url string) (vaultsync.Result, error) {
	c.vaultLock.Lock()
	defer c.vaultLock.Unlock()
	me, err := LoadIdentity(c.cfg.CryptIdentity)
	if err == nil {
		err = c.setUp(url, func(remote string) {
			if remote != "" {
				check(errors.New("the remote already holds an encrypted vault; use `engram crypt join`"))
			}
			s := &session{c: c, kr: newKeyring()}
			s.writeMember(me.Member())
			s.commit()
		})
	}
	if err != nil {
		return vaultsync.Result{}, err
	}
	return c.run(nil)
}

// Join clones the encrypted vault a member added this machine to and
// decrypts it into the vault. Files already in the vault are published
// only with publishExisting: one that differs from the shared version stays
// and the shared version is saved beside it as a conflict copy. With
// ErrNonEmptyVault, the existing files are returned.
func (c *Crypt) Join(url string, publishExisting bool) (existing []string, res vaultsync.Result, err error) {
	c.vaultLock.Lock()
	defer c.vaultLock.Unlock()
	sr, err := scanVault(c.vault)
	if _, kerr := LoadIdentity(c.cfg.CryptIdentity); kerr != nil || err != nil {
		return nil, res, errors.Join(kerr, err)
	}
	for p := range sr.files {
		existing = append(existing, p)
	}
	if slices.Sort(existing); len(existing) > 0 && !publishExisting {
		return existing, res, ErrNonEmptyVault
	}
	var syncErr error
	err = c.setUp(url, func(remote string) {
		if remote == "" {
			check(errors.New("the remote holds no encrypted vault yet; run `engram crypt init` first"))
		}
		c.must("checkout", "-q", "-B", c.branch, remote)
		res, syncErr = c.run(nil)
		if nm := (*NotMemberError)(nil); errors.As(syncErr, &nm) {
			check(syncErr)
		}
	})
	return nil, res, cmp.Or(err, syncErr) // after joining, a later sync retries what failed
}

// Members lists the members as of the last sync, by label.
func (c *Crypt) Members() (ms []Member, err error) {
	err = c.read(func(s *session) {
		ms, _ = s.members()
		slices.SortFunc(ms, func(a, b Member) int { return strings.Compare(a.Label, b.Label) })
	})
	return ms, err
}

// read opens the repository for a command that changes nothing on the remote.
func (c *Crypt) read(f func(*session)) (err error) {
	c.vaultLock.Lock()
	defer c.vaultLock.Unlock()
	defer catch(&err)
	s, unlock := c.open(&vaultsync.Result{})
	defer unlock()
	f(s)
	return nil
}

// admin runs a sync with a member change that is committed and pushed with it.
func (c *Crypt) admin(change func(*session)) (vaultsync.Result, error) {
	if c.cfg.ReadOnly {
		return vaultsync.Result{}, errors.New("ENGRAM_READ_ONLY is set; member changes are refused")
	}
	c.vaultLock.Lock()
	defer c.vaultLock.Unlock()
	return c.run(change)
}

// Add gives a new member a copy of the keyring. Nothing is re-encrypted.
func (c *Crypt) Add(recipient, label string) (Member, vaultsync.Result, error) {
	m, err := NewMember(recipient, label)
	if err != nil {
		return m, vaultsync.Result{}, err
	}
	res, err := c.admin(func(s *session) {
		if fsutil.Exists(c.dir + "/" + memberPath(m.Recipient)) {
			check(fmt.Errorf("%s is already a member", m.Label))
		}
		s.writeMember(m)
	})
	return m, res, err
}

// Remove deletes a member's keyring copy, puts a fresh vault identity in
// front and re-encrypts every note and keyring copy to it in one commit.
func (c *Crypt) Remove(who string) (gone Member, res vaultsync.Result, err error) {
	res, err = c.admin(func(s *session) {
		ms, _ := s.members()
		ms = slices.DeleteFunc(ms, func(m Member) bool { return m.Recipient != who && m.Label != who })
		if len(ms) != 1 {
			check(fmt.Errorf("no member, or more than one, has the key or label %q", who))
		} else if ms[0].Recipient == s.me.Recipient() {
			check(errors.New("refusing to remove this machine's own key; run remove on another member's machine"))
		}
		gone = ms[0]
		c.must("rm", "-q", "--", memberPath(gone.Recipient))
		s.refresh(true)
	})
	return gone, res, err
}

// Reencrypt re-encrypts every object the newest vault identity cannot open.
func (c *Crypt) Reencrypt() (vaultsync.Result, error) {
	return c.admin(func(s *session) { s.reencrypt(false) })
}

// Log lists the commits that changed the encrypted file of the note at
// vault path p, newest first: on any branch of the history, merges and
// re-encryptions included.
func (c *Crypt) Log(p string) (lines []string, err error) {
	err = c.read(func(s *session) {
		what := map[string]string{"A": " created", "M": " changed", "D": " deleted"}
		for _, line := range strings.Fields(c.must("log", "--full-history", "--diff-merges=first-parent", "--format=%h", "--name-status", "--", s.kr.objectPath(p))) {
			if w, ok := what[line]; ok && len(lines) > 0 {
				lines[len(lines)-1] += w
			} else if !strings.Contains(line, "/") {
				lines = append(lines, line)
			}
		}
	})
	return lines, err
}

// Show returns the note at vault path p as of commit rev.
func (c *Crypt) Show(rev, p string) (content []byte, err error) {
	err = c.read(func(s *session) {
		obj := s.kr.objectPath(p)
		commit, err := c.git("rev-parse", "--verify", "-q", rev+"^{commit}")
		if err != nil || strings.HasPrefix(rev, "-") {
			check(fmt.Errorf("no commit %q in the encrypted repository", rev))
		}
		cipher, err := c.git("cat-file", "blob", strings.TrimSpace(commit)+":"+obj)
		if err != nil {
			check(fmt.Errorf("%s does not exist at %s; `engram crypt log` lists the commits that changed it", p, rev))
		}
		_, content, err = s.openObject(obj, []byte(cipher))
		check(err)
	})
	return content, err
}

// writeMember writes m's keyring copy, encrypted to m and to the newest
// vault identity, so every member can list the members.
func (s *session) writeMember(m Member) {
	to, err := age.ParseHybridRecipient(m.Recipient)
	check(err)
	check(os.MkdirAll(s.c.dir+"/keys", 0o700))
	check(os.WriteFile(s.c.dir+"/"+memberPath(m.Recipient), encrypt(packMember(m, s.kr), to, s.kr.newest().Recipient()), 0o600))
}

// members decrypts every keyring file and adds the identities they hold
// to s.kr. stale lists the members whose file holds less than s.kr or is
// not encrypted to its newest identity.
func (s *session) members() (ms, stale []Member) {
	var krs []*keyring
	for _, p := range strings.Split(s.c.must("ls-files", "-z", "--", "keys"), "\x00") {
		cipher, rerr := os.ReadFile(s.c.dir + "/" + p)
		plain, derr := decrypt(cipher, s.kr.identities()...)
		m, kr, uerr := unpackMember(plain)
		if !memberRE.MatchString(p) || rerr != nil {
			continue
		} else if derr != nil || uerr != nil || memberPath(m.Recipient) != p {
			s.warn("keyring file %s cannot be read with this vault's keys", p)
			continue
		}
		s.kr.union(kr)
		ms, krs = append(ms, m), append(krs, kr)
		if !opens(cipher, s.kr.newest()) {
			krs[len(krs)-1] = nil
		}
	}
	for i, m := range ms {
		if krs[i] == nil || !bytes.Equal(packMember(m, krs[i]), packMember(m, s.kr)) {
			stale = append(stale, m)
		}
	}
	return ms, stale
}

// refresh rewrites keyring files that miss identities this machine knows,
// such as one added while another member was removed. With rotate, or when
// the keyring joins two that both rotated (its newest generation is below
// the number of identities), it first puts a fresh vault identity in front,
// rewrites every keyring file and re-encrypts every object to it. After a
// merge of two sides with different newest identities, it re-encrypts the
// objects not encrypted to the newest one.
func (s *session) refresh(rotate bool) {
	ms, stale := s.members()
	if rotate || s.kr.keys[0].gen < len(s.kr.keys) {
		s.kr.rotate()
		s.reencrypt(true)
		stale = ms
	} else if s.mixed {
		s.reencrypt(false)
	}
	s.mixed = false
	for _, m := range stale {
		s.writeMember(m)
	}
	s.commit()
}

// reencrypt re-encrypts to the newest vault identity all objects, or only
// those it cannot open.
func (s *session) reencrypt(all bool) {
	for _, p := range strings.Split(s.c.must("ls-files", "-z", "--", "o"), "\x00") {
		cipher, rerr := os.ReadFile(s.c.dir + "/" + p)
		if p == "" || rerr != nil || !all && opens(cipher, s.kr.newest()) {
			continue
		}
		plain, err := decrypt(cipher, s.kr.identities()...)
		if err != nil {
			s.warn("object %s cannot be read with this vault's keys and was not re-encrypted", p)
			continue
		}
		check(os.WriteFile(s.c.dir+"/"+p, encrypt(plain, s.kr.newest().Recipient()), 0o600))
	}
}
