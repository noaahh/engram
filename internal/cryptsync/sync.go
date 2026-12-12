// Package cryptsync synchronises a plaintext vault through a git remote
// that holds only ciphertext.
//
// Each machine keeps its vault as ordinary files and, in a dot folder next
// to them, a bare git repository that only engram writes. The repository's
// tree holds one age-encrypted object per vault file under a random id, with
// the file's path inside the ciphertext, and an encrypted members file.
// git only stores and moves ciphertext; merging is done by engram on
// decrypted text, with the rules of engram's plain git sync. Everyone who
// can write to the remote is trusted; the remote's host is not trusted to
// read. See docs/encrypted-sync.md.
package cryptsync

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/noaahh/engram/internal/config"
	"github.com/noaahh/engram/internal/fsutil"
	"github.com/noaahh/engram/internal/textutil"
	"github.com/noaahh/engram/internal/vaultsync"
)

// DefaultBranch is the remote branch when ENGRAM_GIT_BRANCH is not set.
const DefaultBranch = "main"

const (
	pushAttempts       = 3
	lockWait           = 20 * time.Second
	maxRecords         = 20
	defaultMaxDeferred = 64
)

// NotMemberError means this machine's key cannot read the remote: it was
// never added, it was removed, the identity file holds another key, or the
// remote went back to a state from before this machine was added.
type NotMemberError struct{ Msg string }

func (e *NotMemberError) Error() string { return e.Msg }

// Crypt is the encrypted implementation of vaultsync.Syncer.
type Crypt struct {
	cfg       *config.Config
	vault     string
	dir       string
	vaultLock *sync.Mutex
	onChanged func()
	repo      *repo

	// Hook runs at named steps of a sync. A non-nil error stops the sync
	// there, as a crash would; tests use it.
	Hook func(step string) error

	// maxDeferred overrides the deferral bound when positive; tests use it.
	maxDeferred int

	ciOnce sync.Once
	ci     bool

	// Counters for tests and measurements.
	Encrypted atomic.Int64
	Decrypted atomic.Int64

	stateMu         sync.Mutex
	lastPullAt      string
	lastPullError   string
	lastPushAt      string
	lastPushError   string
	pendingWarnings []string
	shownStanding   []string
	shownPending    map[string]bool

	loopMu sync.Mutex
	stop   chan struct{}
	done   chan struct{}
}

// New returns the encrypted syncer for cfg.
func New(cfg *config.Config, vaultLock *sync.Mutex, onPullChanged func()) *Crypt {
	cfg.Normalize()
	branch := cfg.GitBranch
	if branch == "" {
		branch = DefaultBranch
	}
	return &Crypt{
		cfg: cfg, vault: cfg.Vault, dir: cfg.CryptDir, vaultLock: vaultLock, onChanged: onPullChanged,
		repo: &repo{dir: cfg.CryptDir, remote: cfg.GitRemote, branch: branch},
	}
}

// Enabled reports whether encrypted sync is switched on.
func (c *Crypt) Enabled() bool { return c.cfg.CryptSync }

// Dir is the encrypted repository folder.
func (c *Crypt) Dir() string { return c.dir }

func (c *Crypt) deferLimit() int {
	if c.maxDeferred > 0 {
		return c.maxDeferred
	}
	return defaultMaxDeferred
}

func (c *Crypt) hook(step string) error {
	if c.Hook == nil {
		return nil
	}
	return c.Hook(step)
}

func (c *Crypt) caseInsensitive() bool {
	c.ciOnce.Do(func() { c.ci = caseInsensitive(c.vault) })
	return c.ci
}

func (c *Crypt) identity() (*Identity, error) { return LoadIdentity(c.cfg.CryptIdentity) }

func stamp() string { return time.Now().UTC().Format("2006-01-02 15:04") + " UTC" }

func (c *Crypt) setPull(err string) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if err == "" {
		c.lastPullAt, c.lastPullError = stamp(), ""
	} else {
		c.lastPullError = err
	}
}

func (c *Crypt) setPush(err string) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if err == "" {
		c.lastPushAt, c.lastPushError = stamp(), ""
	} else {
		c.lastPushError = err
	}
}

// recordBackgroundWarnings keeps the warnings of a sync no tool asked for,
// so the next tool response shows them.
func (c *Crypt) recordBackgroundWarnings(ws []string) {
	if len(ws) == 0 {
		return
	}
	if stateExists(c.dir) {
		if unlock, err := flock(c.dir, lockWait); err == nil {
			defer unlock()
			if st, err := loadState(c.dir); err == nil {
				st.addPendingWarnings(ws...)
				if saveState(c.dir, st) == nil {
					return
				}
			}
		}
	}
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	c.pendingWarnings = appendUnique(c.pendingWarnings, ws...)
	if len(c.pendingWarnings) > maxRecords {
		c.pendingWarnings = c.pendingWarnings[len(c.pendingWarnings)-maxRecords:]
	}
}

func appendUnique(dst []string, src ...string) []string {
	for _, w := range src {
		if w != "" && !slices.Contains(dst, w) {
			dst = append(dst, w)
		}
	}
	return dst
}

// attachWarnings adds the standing deferrals and any undelivered background
// warnings to a tool result, and drains the latter.
func (c *Crypt) attachWarnings(res *vaultsync.Result) {
	var extra []string
	if stateExists(c.dir) {
		if unlock, err := flock(c.dir, lockWait); err == nil {
			if st, err := loadState(c.dir); err == nil {
				extra = appendUnique(extra, deferredList(st.Deferred)...)
				if len(st.PendingWarnings) > 0 {
					extra = appendUnique(extra, st.PendingWarnings...)
					st.PendingWarnings = nil
					_ = saveState(c.dir, st)
				}
			}
			unlock()
		}
	}
	c.stateMu.Lock()
	extra = appendUnique(extra, c.pendingWarnings...)
	c.pendingWarnings = nil
	c.stateMu.Unlock()
	res.Warnings = appendUnique(res.Warnings, extra...)
}

// DrainToolWarnings returns, for read tools, deferrals that are new since
// they were last shown and undelivered background warnings. It never writes
// the state.
func (c *Crypt) DrainToolWarnings() []string {
	if !c.Enabled() {
		return nil
	}
	c.vaultLock.Lock()
	defer c.vaultLock.Unlock()
	var standing, bg []string
	if st, err := loadState(c.dir); err == nil {
		standing = deferredList(st.Deferred)
		bg = appendUnique(bg, st.PendingWarnings...)
	}
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	bg = appendUnique(bg, c.pendingWarnings...)
	c.pendingWarnings = nil
	var out []string
	for _, w := range standing {
		if !slices.Contains(c.shownStanding, w) {
			out = append(out, w)
		}
	}
	c.shownStanding = standing
	if c.shownPending == nil {
		c.shownPending = map[string]bool{}
	}
	for _, w := range bg {
		if !c.shownPending[w] {
			out = appendUnique(out, w)
			c.shownPending[w] = true
		}
	}
	return out
}

// vaultMergeInProgress names a git operation a person has under way when
// the vault is itself a git repository. engram never interferes with it.
func (c *Crypt) vaultMergeInProgress() string {
	dotGit := filepath.Join(c.vault, ".git")
	if !fsutil.Exists(dotGit) {
		return ""
	}
	gitDir := dotGit
	if fsutil.IsFile(dotGit) {
		b, err := os.ReadFile(dotGit)
		if err != nil {
			return ""
		}
		d, ok := strings.CutPrefix(strings.TrimSpace(string(b)), "gitdir: ")
		if !ok {
			return ""
		}
		if !filepath.IsAbs(d) {
			d = filepath.Join(c.vault, d)
		}
		gitDir = d
	}
	for _, name := range []string{"MERGE_HEAD", "rebase-merge", "rebase-apply", "CHERRY_PICK_HEAD", "REVERT_HEAD"} {
		if fsutil.Exists(filepath.Join(gitDir, name)) {
			return name
		}
	}
	return ""
}

// Syncer interface --------------------------------------------------------------

func (c *Crypt) report(res *vaultsync.Result, err error, push bool) {
	if err == nil {
		return
	}
	msg := "encrypted sync: " + redact(err.Error())
	if push {
		c.setPush(msg)
	}
	res.Warnings = append(res.Warnings, msg)
}

// Pull takes the vault lock and pulls. Background pulls keep their warnings
// for the next tool response.
func (c *Crypt) Pull(reason string) vaultsync.Result {
	if !c.Enabled() {
		return vaultsync.Result{}
	}
	c.vaultLock.Lock()
	defer c.vaultLock.Unlock()
	res, err := c.run(reason, opts{})
	c.report(&res, err, false)
	if reason == "startup" || reason == "periodic" {
		c.recordBackgroundWarnings(res.Warnings)
	}
	return res
}

// PullLocked merges remote changes into the vault. The caller holds the vault lock.
func (c *Crypt) PullLocked(reason string) vaultsync.Result {
	if !c.Enabled() {
		return vaultsync.Result{}
	}
	res, err := c.run(reason, opts{})
	c.report(&res, err, false)
	c.attachWarnings(&res)
	return res
}

// CommitAndPushLocked publishes everything the vault has that the remote
// does not. The paths and the message are not used: every pending change
// is encrypted, and a descriptive message would name the note.
func (c *Crypt) CommitAndPushLocked(paths []string, message string) vaultsync.Result {
	var res vaultsync.Result
	if !c.Enabled() || c.cfg.ReadOnly {
		return res
	}
	res, err := c.run("write", opts{push: true})
	if err != nil && !res.Pushed {
		err = fmt.Errorf("write saved in the vault but not synced: %w", err)
	}
	c.report(&res, err, true)
	c.attachWarnings(&res)
	return res
}

// PushPending publishes pending local changes, such as hand edits, merges
// made by a background pull, or writes whose push failed.
func (c *Crypt) PushPending() (bool, string) {
	if !c.Enabled() || c.cfg.ReadOnly {
		return false, ""
	}
	c.vaultLock.Lock()
	defer c.vaultLock.Unlock()
	res, err := c.run("pending", opts{push: true})
	c.report(&res, err, true)
	c.recordBackgroundWarnings(res.Warnings)
	if err != nil {
		return res.Pushed, redact(err.Error())
	}
	return res.Pushed, ""
}

func (c *Crypt) pullLoop(stop, done chan struct{}) {
	defer close(done)
	interval := time.Duration(c.cfg.GitPullInterval * float64(time.Second))
	timer := time.NewTimer(interval)
	defer timer.Stop()
	for {
		select {
		case <-stop:
			return
		case <-timer.C:
		}
		func() {
			defer func() {
				if r := recover(); r != nil {
					c.setPull(fmt.Sprintf("periodic sync failed: %v", r))
				}
			}()
			if c.cfg.ReadOnly {
				c.Pull("periodic")
			} else {
				c.PushPending()
			}
		}()
		timer.Reset(interval)
	}
}

// Start begins periodic background syncing when an interval is set.
func (c *Crypt) Start() {
	if !c.Enabled() || c.cfg.GitPullInterval <= 0 {
		return
	}
	c.loopMu.Lock()
	defer c.loopMu.Unlock()
	if c.stop != nil {
		return
	}
	c.stop = make(chan struct{})
	c.done = make(chan struct{})
	go c.pullLoop(c.stop, c.done)
}

// Stop ends periodic syncing, waiting up to two seconds for a sync in
// progress. A sync cut short by the process exiting is repaired by the next
// one.
func (c *Crypt) Stop() {
	c.loopMu.Lock()
	stop, done := c.stop, c.done
	c.stop, c.done = nil, nil
	c.loopMu.Unlock()
	if stop == nil {
		return
	}
	close(stop)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}

// Status ------------------------------------------------------------------------

// Status is a snapshot of the encrypted vault for doctor and the CLI.
type Status struct {
	Initialised bool
	StateErr    error
	RemoteURL   string
	Branch      string
	Base        string
	Objects     int
	// Stale counts objects not encrypted to exactly the current members.
	Stale     int
	Pending   int
	Me        *Member
	KeyErr    error
	Members   []Member
	Deferred  map[string]Deferral
	Warnings  []string
	Conflicts []vaultsync.ConflictRecord
	ScanWarns []string
}

// StatusLocked reads the local state without touching the remote. The
// caller holds the vault lock.
func (c *Crypt) StatusLocked() Status {
	s := Status{RemoteURL: c.repo.remoteURL(), Branch: c.repo.branch}
	if id, err := c.identity(); err != nil {
		s.KeyErr = err
	} else {
		m := id.Member()
		s.Me = &m
	}
	st, err := loadState(c.dir)
	if err != nil {
		if stateExists(c.dir) || s.RemoteURL != "" {
			s.StateErr = err
		}
		return s
	}
	s.Initialised = true
	s.Base, s.Objects, s.Deferred = st.Base, len(st.Entries), st.Deferred
	s.Members = st.members()
	digest := setDigest(s.Members)
	for _, e := range st.Entries {
		if e.To != digest {
			s.Stale++
		}
	}
	s.Warnings = slices.Clone(st.PendingWarnings)
	s.Conflicts = slices.Clone(st.Conflicts)
	if sr, err := scanVault(c.vault); err == nil {
		s.Pending = c.pendingCount(st, sr) + len(sr.twins)
		s.ScanWarns = sr.warnings
		for _, tw := range sr.twins {
			s.ScanWarns = append(s.ScanWarns, tw.warning())
		}
	}
	return s
}

// pendingCount is how many vault files differ from what the remote has.
func (c *Crypt) pendingCount(st *State, sr scanResult) int {
	v := localView(st.vaultBase(), sr, c.vault, c.caseInsensitive())
	n := len(v.newFiles)
	for oid, b := range st.Entries {
		if _, deferred := st.Deferred[oid]; deferred || v.unscanned[oid] != "" {
			continue
		}
		if l := v.local[oid]; l == nil || l.path != b.Path || l.hash != b.SHA256 {
			n++
		}
	}
	return n
}

// DoctorLines reports encrypted sync health; with fix it syncs first, which
// pulls, retries deferred files, re-encrypts objects that are not encrypted
// to exactly the current members and publishes pending changes.
func (c *Crypt) DoctorLines(fix bool) []string {
	if !c.Enabled() {
		return []string{"git sync: disabled"}
	}
	var lines []string
	if fix {
		c.vaultLock.Lock()
		res, err := c.run("doctor", opts{push: !c.cfg.ReadOnly})
		c.report(&res, err, true)
		c.vaultLock.Unlock()
		if res.Changed {
			lines = append(lines, "crypt sync: pulled remote changes")
		}
		if res.Pushed {
			lines = append(lines, "crypt sync: pushed pending local changes")
		}
		for _, w := range res.Warnings {
			lines = append(lines, "WARNING: "+w)
		}
	}
	c.vaultLock.Lock()
	s := c.StatusLocked()
	merge := c.vaultMergeInProgress()
	c.vaultLock.Unlock()

	mode := "read-write"
	if c.cfg.ReadOnly {
		mode = "read-only, pull only"
	}
	lines = append(lines, fmt.Sprintf("crypt sync: enabled (%s), remote=%s, branch=%s, dir=%s, pull_interval=%ss",
		mode, orNone(redact(s.RemoteURL)), s.Branch, c.dir, textutil.G6(c.cfg.GitPullInterval)))
	if s.KeyErr != nil {
		lines = append(lines, "crypt sync: WARNING: "+s.KeyErr.Error()+"; nothing is synced, and nothing ever falls back to plaintext")
	} else {
		lines = append(lines, fmt.Sprintf("crypt sync identity: %s %s (%s)", s.Me.Label, s.Me.Recipient, c.cfg.CryptIdentity))
	}
	if !s.Initialised {
		if s.StateErr != nil {
			lines = append(lines, "crypt sync: WARNING: "+stateLost(s.StateErr, s.RemoteURL).Error())
		} else {
			lines = append(lines, "crypt sync: WARNING: no encrypted vault here yet; run `engram crypt init` or `engram crypt join`")
		}
		return lines
	}
	lines = append(lines, fmt.Sprintf("crypt sync state: base=%s, objects=%d, pending local changes=%d, deferred=%d",
		orNone(short(s.Base)), s.Objects, s.Pending, len(s.Deferred)))
	if s.Stale > 0 {
		lines = append(lines, fmt.Sprintf("WARNING: %d objects are not encrypted to exactly the current members; the next sync re-encrypts them (memory_doctor with fix=true does it now)", s.Stale))
	} else {
		lines = append(lines, "crypt sync encryption: every object and the members file are encrypted to exactly the current members")
	}
	lines = append(lines, fmt.Sprintf("crypt sync members (%d):", len(s.Members)))
	for _, m := range sortMembers(s.Members) {
		tag := ""
		if s.Me != nil && m.Recipient == s.Me.Recipient {
			tag = " (this machine)"
		}
		lines = append(lines, fmt.Sprintf("  %s %s%s", m.Label, m.Recipient, tag))
	}
	if s.Me != nil && len(s.Members) > 0 {
		if _, ok := findMember(s.Members, s.Me.Recipient); !ok {
			lines = append(lines, "WARNING: this machine's key is not a member of the vault; writes stay local")
		}
	}
	if merge != "" {
		lines = append(lines, "WARNING: a git merge that engram did not start is in progress in the vault ("+merge+"); encrypted sync is paused")
	}
	for _, w := range s.ScanWarns {
		lines = append(lines, "WARNING: "+w)
	}
	for _, w := range deferredList(s.Deferred) {
		lines = append(lines, "WARNING: "+w)
	}
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	pull, push := "not run yet", "not run yet"
	switch {
	case c.lastPullError != "":
		pull = "WARNING: " + c.lastPullError
	case c.lastPullAt != "":
		pull = "ok (" + c.lastPullAt + ")"
	}
	switch {
	case c.lastPushError != "":
		push = "WARNING: " + c.lastPushError
	case c.lastPushAt != "":
		push = "ok (" + c.lastPushAt + ")"
	}
	lines = append(lines, fmt.Sprintf("crypt sync status: pull=%s; push=%s", pull, push))
	for _, w := range appendUnique(slices.Clone(s.Warnings), c.pendingWarnings...) {
		lines = append(lines, "WARNING: "+w)
	}
	for _, rec := range s.Conflicts {
		lines = append(lines, fmt.Sprintf("WARNING: unresolved conflict copy from %s: %s -> %s (review and merge manually)",
			rec.At, rec.Path, rec.ConflictCopy))
	}
	return lines
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

var _ vaultsync.Syncer = (*Crypt)(nil)
