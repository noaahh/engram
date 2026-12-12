package cryptsync

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/noaahh/engram/internal/fsutil"
	"github.com/noaahh/engram/internal/vaultsync"
)

const (
	stateFile    = "engram-state.json"
	lockFile     = "engram.lock"
	stateVersion = 4
)

// Entry is one object as this machine knows it: the vault path it decrypts
// to, the SHA-256 of the file's bytes, the git blob holding the ciphertext
// and the digest of the member set that blob is encrypted to.
type Entry struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Blob   string `json:"blob"`
	To     string `json:"to"`
}

// State is what one machine remembers between syncs. It never leaves the
// machine and is replaced atomically, only after the step it records is
// durable: the vault is written before the state moves to a remote head,
// and a commit of ours becomes the base only after the push succeeded.
type State struct {
	Version int `json:"version"`
	// Base is the commit the next publish builds on, "" before the first.
	Base string `json:"base"`
	// Entries is the tree the next publish starts from: the base's objects,
	// or after a merge that was not a fast-forward the merged objects.
	Entries map[string]Entry `json:"entries"`
	// Members is the member set the next publish encrypts to, as
	// "<recipient> <label>" lines.
	Members []string `json:"members"`
	// MembersBlob and TreeMembers are the members file in the base's tree
	// and the member lines it holds, so a publish rewrites it only when the
	// member set changed.
	MembersBlob string   `json:"members_blob"`
	TreeMembers []string `json:"tree_members"`
	// Merged lists commits of this machine's own history that a pull merged
	// but the remote branch does not contain, after the remote moved back or
	// to another branch. The next commit names them as further parents, so
	// later merges on any machine find the right common commit and a
	// deletion or removal on one branch is not undone by the other.
	Merged []string `json:"merged,omitempty"`
	// Ahead is set when Entries keep objects the base's tree does not have,
	// so the next publish commits even if the vault did not change.
	Ahead bool `json:"ahead,omitempty"`
	// Deferred lists objects that this vault does not hold as Entries says,
	// because writing them failed here. Merges use the recorded vault-side
	// version as their base, publishing leaves these objects as Entries has
	// them, and every sync tries again.
	Deferred map[string]Deferral `json:"deferred,omitempty"`
	// PendingWarnings holds warnings from background syncs until a tool
	// response delivers them.
	PendingWarnings []string `json:"pending_warnings,omitempty"`
	// Conflicts keeps recent conflict copy records across restarts.
	Conflicts []vaultsync.ConflictRecord `json:"conflicts,omitempty"`
}

// Deferral is one object the vault could not take in.
type Deferral struct {
	// Base is the version the vault still holds; nil when the vault never
	// held the object.
	Base   *Entry `json:"base,omitempty"`
	Path   string `json:"path"`
	Reason string `json:"reason"`
	// Opaque marks a remote object this machine cannot read; it does not
	// count towards the deferral bound.
	Opaque bool `json:"opaque,omitempty"`
}

// vaultBase is the base as the vault reflects it: the entries, with
// deferred objects at the version the vault still holds.
func (s *State) vaultBase() map[string]Entry {
	out := make(map[string]Entry, len(s.Entries))
	for id, e := range s.Entries {
		out[id] = e
	}
	for id, d := range s.Deferred {
		if d.Base == nil {
			delete(out, id)
		} else {
			out[id] = *d.Base
		}
	}
	return out
}

// members is the member set this machine works with: the base's, merged
// with changes not published yet.
func (s *State) members() []Member { return parseMemberLines(s.Members) }

// treeMembers is the member set in the base commit's members file.
func (s *State) treeMembers() []Member { return parseMemberLines(s.TreeMembers) }

func parseMemberLines(lines []string) []Member {
	var out []Member
	for _, line := range lines {
		r, l, _ := strings.Cut(line, " ")
		out = append(out, Member{Recipient: r, Label: l})
	}
	return out
}

func memberLines(ms []Member) []string {
	var out []string
	for _, m := range sortMembers(ms) {
		out = append(out, m.Recipient+" "+m.Label)
	}
	return out
}

func (s *State) addPendingWarnings(ws ...string) {
	for _, w := range ws {
		if w != "" && !slices.Contains(s.PendingWarnings, w) {
			s.PendingWarnings = append(s.PendingWarnings, w)
		}
	}
	if len(s.PendingWarnings) > maxRecords {
		s.PendingWarnings = s.PendingWarnings[len(s.PendingWarnings)-maxRecords:]
	}
}

func (s *State) addConflicts(rs []vaultsync.ConflictRecord) {
	s.Conflicts = append(s.Conflicts, rs...)
	if len(s.Conflicts) > maxRecords {
		s.Conflicts = s.Conflicts[len(s.Conflicts)-maxRecords:]
	}
}

func loadState(dir string) (*State, error) {
	b, err := os.ReadFile(filepath.Join(dir, stateFile))
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("%s is corrupt: %v", stateFile, err)
	}
	if s.Version != stateVersion {
		return nil, fmt.Errorf("%s has version %d, this engram understands %d", stateFile, s.Version, stateVersion)
	}
	if s.Entries == nil {
		s.Entries = map[string]Entry{}
	}
	return &s, nil
}

func saveState(dir string, s *State) error {
	s.Version = stateVersion
	b, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, stateFile), append(b, '\n'))
}

// writeFileAtomic writes a private file in the encrypted repository folder.
func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	if err != nil {
		os.Remove(name)
		return err
	}
	syncDir(filepath.Dir(path))
	return nil
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
}

// fsyncFile hands a file's data to the device with a plain fsync. On macOS
// (*os.File).Sync is F_FULLFSYNC, which also flushes the drive's cache and
// costs about 10 ms a call; a sync that writes 1,000 vault files pays that
// once instead, when the state file is saved with Sync after them. Nothing
// counts as synced before the state file is durable, and on Linux both calls
// are the same fsync.
func fsyncFile(f *os.File) error { return syscall.Fsync(int(f.Fd())) }

func fsyncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		fsyncFile(d)
		d.Close()
	}
}

// The process lock -------------------------------------------------------------

// errBusy means another engram process holds the sync lock.
var errBusy = errors.New("another engram process is syncing this vault; try again shortly")

// flock takes the encrypted repository's lock, so two engram processes on
// one vault (a server and a CLI command, or two stdio servers) never sync
// at the same time. The kernel releases it if the process dies.
func flock(dir string, wait time.Duration) (func(), error) {
	f, err := os.OpenFile(filepath.Join(dir, lockFile), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(wait)
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			cleanStateTemps(dir)
			return func() {
				syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				f.Close()
			}, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) || time.Now().After(deadline) {
			f.Close()
			if errors.Is(err, syscall.EWOULDBLOCK) {
				return nil, errBusy
			}
			return nil, err
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// cleanStateTemps removes temporary files a crashed process left in the
// encrypted repository folder. Callers hold the repository lock.
func cleanStateTemps(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		switch {
		case strings.HasPrefix(name, ".tmp-") && e.Type().IsRegular():
			os.Remove(filepath.Join(dir, name))
		case strings.HasPrefix(name, "tmp-blobs-") || strings.HasPrefix(name, "tmp-index-"):
			os.RemoveAll(filepath.Join(dir, name))
		}
	}
}

// stateExists reports whether the folder holds an initialised encrypted vault.
func stateExists(dir string) bool { return fsutil.IsFile(filepath.Join(dir, stateFile)) }
