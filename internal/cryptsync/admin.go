package cryptsync

import (
	"errors"
	"fmt"
	"strings"

	"github.com/noaahh/engram/internal/vaultsync"
)

// The operations behind `engram crypt`. Each takes the vault lock of its
// Crypt and the process lock of the encrypted repository for the whole
// command, so it is safe next to a running server.

var (
	// ErrNonEmptyVault means join found files in the vault folder and needs
	// the explicit flag to merge and publish them.
	ErrNonEmptyVault = errors.New("vault folder is not empty")
	errReadOnly      = errors.New("ENGRAM_READ_ONLY is set: this machine pulls but never pushes, so it cannot change the vault's members or objects")
)

const existingSampleLimit = 10

func (c *Crypt) withLocks(f func(id *Identity) (vaultsync.Result, error)) (vaultsync.Result, error) {
	c.vaultLock.Lock()
	defer c.vaultLock.Unlock()
	id, err := c.identity()
	if err != nil {
		return vaultsync.Result{}, err
	}
	if op := c.vaultMergeInProgress(); op != "" {
		return vaultsync.Result{}, fmt.Errorf("a git merge that engram did not start is in progress in the vault (%s); "+
			"encrypted sync is paused until it is committed or aborted", op)
	}
	if err := c.repo.initBare(""); err != nil {
		return vaultsync.Result{}, err
	}
	unlock, err := flock(c.dir, lockWait)
	if err != nil {
		return vaultsync.Result{}, err
	}
	defer unlock()
	return f(id)
}

// Init creates an encrypted vault on a remote that has none yet, with this
// machine as the only member, and pushes the vault's files.
func (c *Crypt) Init(remoteURL string) (vaultsync.Result, error) {
	if c.cfg.ReadOnly {
		return vaultsync.Result{}, errReadOnly
	}
	if stateExists(c.dir) {
		return c.withLocks(func(id *Identity) (vaultsync.Result, error) {
			st, err := loadState(c.dir)
			if err != nil {
				return vaultsync.Result{}, err
			}
			if st.Base != "" {
				return vaultsync.Result{}, fmt.Errorf("%s already holds an encrypted vault", c.dir)
			}
			// An init that stopped before its first push: finish it.
			return c.runFlocked(id, "init", opts{push: true})
		})
	}
	if remoteURL == "" {
		return vaultsync.Result{}, errors.New("init needs the remote's URL")
	}
	if err := c.repo.initBare(remoteURL); err != nil {
		return vaultsync.Result{}, err
	}
	return c.withLocks(func(id *Identity) (vaultsync.Result, error) {
		head, err := c.repo.fetch()
		if err != nil {
			return vaultsync.Result{}, fmt.Errorf("cannot reach the remote: %w", err)
		}
		if head != "" {
			return vaultsync.Result{}, fmt.Errorf("the remote already holds a vault on branch %s; use `engram crypt join`", c.repo.branch)
		}
		st := &State{Entries: map[string]Entry{}, Members: memberLines([]Member{id.Member()})}
		if err := saveState(c.dir, st); err != nil {
			return vaultsync.Result{}, err
		}
		return c.runFlocked(id, "init", opts{push: true})
	})
}

// JoinInfo describes the vault a machine joined, or would publish into.
type JoinInfo struct {
	Members        []Member
	ExistingCount  int
	ExistingSample []string
}

// Join connects this machine to an existing encrypted vault once a member
// has added its key. If the vault folder already holds files, it lists them
// and refuses with ErrNonEmptyVault unless publishExisting is set; then the
// files are merged with the remote two ways, without deleting anything.
func (c *Crypt) Join(remoteURL string, publishExisting bool) (JoinInfo, vaultsync.Result, error) {
	var info JoinInfo
	if stateExists(c.dir) {
		if st, err := loadState(c.dir); err == nil && st.Base != "" {
			return info, vaultsync.Result{}, fmt.Errorf("%s already holds an encrypted vault", c.dir)
		}
	}
	if remoteURL == "" {
		return info, vaultsync.Result{}, errors.New("join needs the remote's URL")
	}
	if err := c.repo.initBare(remoteURL); err != nil {
		return info, vaultsync.Result{}, err
	}
	res, err := c.withLocks(func(id *Identity) (vaultsync.Result, error) {
		head, err := c.repo.fetch()
		if err != nil {
			return vaultsync.Result{}, fmt.Errorf("cannot reach the remote: %w", err)
		}
		if head == "" {
			return vaultsync.Result{}, fmt.Errorf("the remote has no encrypted vault on branch %s yet; a member runs `engram crypt init` first", c.repo.branch)
		}
		h, err := c.readTree(id, head, nil)
		if err != nil {
			return vaultsync.Result{}, err
		}
		empty := &State{}
		if h.membersErr != nil {
			return vaultsync.Result{}, c.notMember(empty, id, head, h.membersErr)
		}
		if _, ok := findMember(h.members, id.Recipient()); !ok {
			return vaultsync.Result{}, c.notMember(empty, id, head, errNotListed)
		}
		info.Members = h.members
		if sr, serr := scanVault(c.vault); serr == nil && len(sr.files) > 0 {
			paths := sr.files.paths()
			info.ExistingCount = len(paths)
			info.ExistingSample = paths[:min(existingSampleLimit, len(paths))]
		}
		if info.ExistingCount > 0 && !publishExisting {
			return vaultsync.Result{}, ErrNonEmptyVault
		}
		if err := saveState(c.dir, &State{Entries: map[string]Entry{}}); err != nil {
			return vaultsync.Result{}, err
		}
		return c.runFlocked(id, "join", opts{push: true})
	})
	return info, res, err
}

// Add adds a member and re-encrypts every object to the new set in one
// commit.
func (c *Crypt) Add(recipient, label string) (Member, vaultsync.Result, error) {
	m, err := NewMember(recipient, label)
	if err != nil {
		return Member{}, vaultsync.Result{}, err
	}
	res, err := c.edit(func(ms []Member) []Member {
		for i, x := range ms {
			if x.Recipient == m.Recipient {
				ms[i].Label = m.Label
				return ms
			}
		}
		return append(ms, m)
	})
	return m, res, err
}

// Remove removes a member, named by its key or its label, and re-encrypts
// every object to the others in one commit.
func (c *Crypt) Remove(who string) (Member, vaultsync.Result, error) {
	var removed Member
	res, err := c.withLocks(func(id *Identity) (vaultsync.Result, error) {
		if c.cfg.ReadOnly {
			return vaultsync.Result{}, errReadOnly
		}
		st, err := loadState(c.dir)
		if err != nil {
			return vaultsync.Result{}, stateLost(err, c.repo.remoteURL())
		}
		if removed, err = findWho(st.members(), who); err != nil {
			return vaultsync.Result{}, err
		}
		if removed.Recipient == id.Recipient() {
			return vaultsync.Result{}, errors.New("a machine cannot remove its own key; ask another member to remove it")
		}
		found := false
		res, err := c.runFlocked(id, "remove", opts{push: true, editMembers: func(ms []Member) []Member {
			found = false
			var out []Member
			for _, x := range ms {
				if x.Recipient != removed.Recipient {
					out = append(out, x)
				} else {
					found = true
				}
			}
			return out
		}})
		if err == nil && !found {
			err = fmt.Errorf("%s is not a member of the vault on the remote (a change synced just now already removed it), so there was nothing to remove", removed.Label)
		}
		return res, err
	})
	return removed, res, err
}

func findWho(ms []Member, who string) (Member, error) {
	if m, ok := findMember(ms, who); ok {
		return m, nil
	}
	var byLabel []Member
	for _, m := range ms {
		if m.Label == who {
			byLabel = append(byLabel, m)
		}
	}
	switch len(byLabel) {
	case 1:
		return byLabel[0], nil
	case 0:
		return Member{}, fmt.Errorf("no member has the key or label %q; `engram crypt members` lists them", who)
	}
	return Member{}, fmt.Errorf("more than one member is labelled %q; name the one to remove by its key", who)
}

func (c *Crypt) edit(f func([]Member) []Member) (vaultsync.Result, error) {
	return c.withLocks(func(id *Identity) (vaultsync.Result, error) {
		if c.cfg.ReadOnly {
			return vaultsync.Result{}, errReadOnly
		}
		if _, err := loadState(c.dir); err != nil {
			return vaultsync.Result{}, stateLost(err, c.repo.remoteURL())
		}
		return c.runFlocked(id, "members", opts{push: true, editMembers: f})
	})
}

// Reencrypt encrypts every object again to the current members.
func (c *Crypt) Reencrypt() (vaultsync.Result, error) {
	return c.withLocks(func(id *Identity) (vaultsync.Result, error) {
		if c.cfg.ReadOnly {
			return vaultsync.Result{}, errReadOnly
		}
		if !stateExists(c.dir) {
			return vaultsync.Result{}, fmt.Errorf("%s holds no encrypted vault; run `engram crypt init` or `engram crypt join`", c.dir)
		}
		return c.runFlocked(id, "reencrypt", opts{push: true, reencrypt: true})
	})
}

// Sync pulls and, unless the machine is read-only, publishes once.
func (c *Crypt) Sync() (vaultsync.Result, error) {
	c.vaultLock.Lock()
	defer c.vaultLock.Unlock()
	return c.run("sync", opts{push: true})
}

// MembersReport lists the members as this machine last synced them.
func (c *Crypt) MembersReport() (string, error) {
	c.vaultLock.Lock()
	defer c.vaultLock.Unlock()
	st, err := loadState(c.dir)
	if err != nil {
		return "", stateLost(err, c.repo.remoteURL())
	}
	me := ""
	if id, err := c.identity(); err == nil {
		me = id.Recipient()
	}
	var b strings.Builder
	ms := sortMembers(st.members())
	fmt.Fprintf(&b, "%d members, as of the last sync:\n", len(ms))
	for _, m := range ms {
		tag := ""
		if m.Recipient == me {
			tag = "  (this machine)"
		}
		fmt.Fprintf(&b, "  %s  %s%s\n", m.Label, m.Recipient, tag)
	}
	return b.String(), nil
}
