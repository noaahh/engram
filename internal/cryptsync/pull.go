package cryptsync

import (
	"errors"
	"fmt"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/noaahh/engram/internal/vaultsync"
)

// opts select what a sync does beyond pulling.
type opts struct {
	push bool
	// editMembers, when set, changes the member set; the result is
	// published and everything is re-encrypted to it.
	editMembers func([]Member) []Member
	// reencrypt re-encrypts every object to the current members.
	reencrypt bool
}

// run is one sync: fetch, merge into the vault, and with o.push publish
// what the vault has that the remote does not. The caller holds the vault
// lock.
func (c *Crypt) run(reason string, o opts) (res vaultsync.Result, err error) {
	if c.cfg.ReadOnly {
		o.push = false
	}
	defer func() {
		if err != nil {
			c.setPull("encrypted sync: " + redact(err.Error()))
		}
	}()
	id, err := c.identity()
	if err != nil {
		return res, err
	}
	if !stateExists(c.dir) {
		if c.repo.exists() && c.repo.remoteURL() != "" {
			return res, stateLost(fmt.Errorf("%s not found", stateFile), c.repo.remoteURL())
		}
		return res, fmt.Errorf("encrypted sync is enabled, but %s holds no encrypted vault; run `engram crypt init` or `engram crypt join`", c.dir)
	}
	if op := c.vaultMergeInProgress(); op != "" {
		return res, fmt.Errorf("a git merge that engram did not start is in progress in the vault (%s); "+
			"encrypted sync is paused until it is committed or aborted", op)
	}
	unlock, err := flock(c.dir, lockWait)
	if err != nil {
		return res, err
	}
	defer unlock()
	return c.runFlocked(id, reason, o)
}

// runFlocked runs fetch, pull and publish with both locks held, retrying
// when a push is rejected because the remote moved meanwhile or a vault
// file changed while it was being synced.
func (c *Crypt) runFlocked(id *Identity, reason string, o opts) (res vaultsync.Result, err error) {
	if c.cfg.ReadOnly {
		o.push = false
	}
	res.Warnings = append(res.Warnings, recoverAsides(c.vault, time.Now().UTC().Format("20060102-150405"))...)
	for attempt := 0; ; attempt++ {
		st, err := loadState(c.dir)
		if err != nil {
			return res, stateLost(err, c.repo.remoteURL())
		}
		head, err := c.repo.fetch()
		if err != nil {
			return res, fmt.Errorf("cannot reach the remote (%s): %w", reason, err)
		}
		if err := c.pull(st, id, head, &res); err != nil {
			if errors.Is(err, ErrChanged) && attempt+1 < pushAttempts {
				// A hand edit during the sync: scan again.
				continue
			}
			return res, err
		}
		c.setPull("")
		if !o.push {
			return res, nil
		}
		err = c.publish(st, id, head, &res, o)
		if (errors.Is(err, errRejected) || errors.Is(err, ErrChanged)) && attempt+1 < pushAttempts {
			continue
		}
		if errors.Is(err, errRejected) {
			return res, errors.New("push rejected repeatedly because the remote kept moving; the write is safe in the vault and will be pushed on the next sync")
		}
		return res, err
	}
}

// stateLost words a missing or unreadable engram-state.json.
func stateLost(err error, remoteURL string) error {
	return fmt.Errorf("the local encrypted sync state is missing or unreadable (%v); move %s aside and run `engram crypt join --remote %s --publish-existing`, "+
		"which merges the vault with the remote without deleting anything", err, stateFile, orNone(redact(remoteURL)))
}

// pull brings the remote head into the vault. It merges three ways from
// the last commit this machine's base and the remote head share, on
// decrypted content, and moves the base to the remote head. When the two
// share no history, it merges two ways without deleting anything.
func (c *Crypt) pull(st *State, id *Identity, head string, res *vaultsync.Result) error {
	if head == "" {
		// No remote branch: nothing to take in, and the next publish creates
		// it again. Deferred files still get another try.
		if len(st.Deferred) > 0 {
			return c.integrate(st, id, nil, st.Entries, st.members(), res)
		}
		return nil
	}
	if head == st.Base && len(st.Deferred) == 0 {
		return nil
	}
	known := knownBlobs(st)
	h, err := c.readTree(id, head, known)
	if err != nil {
		return err
	}
	if h.membersErr != nil {
		return c.notMember(st, id, head, h.membersErr)
	}
	if _, ok := findMember(h.members, id.Recipient()); !ok {
		return c.notMember(st, id, head, errNotListed)
	}
	// Merged commits the remote now contains need no recording any more.
	var merged []string
	for _, x := range st.Merged {
		if c.repo.hasCommit(x) {
			if mb, err := c.repo.mergeBase(x, head); err == nil && mb != x {
				merged = append(merged, x)
			}
		}
	}
	// m is the common commit of the remote head and this machine's history
	// (the base and the merged commits not yet published); bases holds all
	// of them when criss-cross merges left more than one.
	m := ""
	var bases []string
	if st.Base != "" {
		if !c.repo.hasCommit(st.Base) {
			res.Warnings = append(res.Warnings, fmt.Sprintf("this machine's last synced commit %s is missing from the encrypted repository; merged with the remote without deleting anything", short(st.Base)))
		} else if bases, err = c.repo.mergeBases(append([]string{head, st.Base}, merged...)...); err != nil {
			return err
		}
		if len(bases) > 0 {
			m = bases[0]
		}
		if len(bases) > 1 {
			m = "virtual"
		}
	}
	// base3 is what the vault is compared against, mm the member set at
	// the merge base (nil when unknown).
	var base3 map[string]Entry
	var mm []Member
	switch {
	case st.Base == "":
		base3, mm = map[string]Entry{}, nil
	case m == st.Base:
		base3, mm = st.Entries, st.treeMembers()
	case m == "":
		// A history that shares nothing with this machine's is taken as a
		// deliberate rewrite: the old history is not pushed back.
		merged = nil
		base3, mm = map[string]Entry{}, nil
		res.Warnings = append(res.Warnings, fmt.Sprintf("the remote history was replaced: remote head %s shares no commit with this machine's last sync %s; "+
			"merged without a common base, so nothing in the vault was deleted, files that differ were kept as conflict copies, "+
			"and files only this vault has are published again", short(head), short(st.Base)))
	case m == head:
		merged = appendUnique(merged, st.Base)
		base3, mm = cloneEntries(h.entries), h.members
		res.Warnings = append(res.Warnings, fmt.Sprintf("the remote branch is behind this machine's last sync (remote head %s is an ancestor of %s); "+
			"the next publish puts the missing changes back", short(head), short(st.Base)))
	default:
		merged = appendUnique(merged, st.Base)
		var unreadable int
		base3, mm, unreadable, err = c.virtualBase(id, bases, known, 0)
		if err != nil {
			return err
		}
		if unreadable > 0 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("%d objects of the common commit cannot be read here; those files are merged without a common version, so nothing is deleted", unreadable))
		}
		res.Warnings = append(res.Warnings, fmt.Sprintf("the remote branch and this machine's last sync %s went different ways; merged remote head %s from their last common commit %s",
			short(st.Base), short(head), short(bases[0])))
	}
	members := h.members
	if st.Base != "" {
		members = mergeMembers(mm, st.members(), h.members)
		if mm == nil {
			var dropped []string
			for _, x := range append(st.members(), h.members...) {
				if !containsRecipient(members, x.Recipient) && !slices.Contains(dropped, x.Label) {
					dropped = append(dropped, x.Label)
				}
			}
			if len(dropped) > 0 {
				res.Warnings = append(res.Warnings, fmt.Sprintf("without a common history the member lists merge to the keys both sides list; "+
					"%s no longer a member: if that is wrong, add them again with `engram crypt add`", strings.Join(dropped, ", ")+map[bool]string{true: " is", false: " are"}[len(dropped) == 1]))
			}
		}
	}
	if _, ok := findMember(members, id.Recipient()); !ok {
		return &NotMemberError{Msg: "this machine was removed from the vault's members by a change the merge kept; ask a member to add it again with " +
			fmt.Sprintf("`engram crypt add %s %s`", id.Recipient(), id.Label)}
	}
	res.Warnings = append(res.Warnings, h.warnings...)
	st.Merged = merged
	return c.integrate(st, id, h, base3, members, res)
}

var errNotListed = errors.New("not listed")

// virtualBase is the merge base the vault merge uses: the decrypted tree
// of the common commit, or with several (after criss-cross merges) their
// merge, built the same way from their own common commits, as git's
// recursive merge does. A key or object a common commit cannot read here
// counts as absent from it.
func (c *Crypt) virtualBase(id *Identity, bases []string, known map[string]Entry, depth int) (map[string]Entry, []Member, int, error) {
	t, err := c.readTree(id, bases[0], known)
	if err != nil {
		return nil, nil, 0, err
	}
	entries, members, unreadable := t.entries, t.members, len(t.unusable)
	if t.membersErr != nil {
		members = nil
	}
	for i := 1; i < len(bases); i++ {
		o, err := c.readTree(id, bases[i], known)
		if err != nil {
			return nil, nil, 0, err
		}
		unreadable += len(o.unusable)
		om := o.members
		if o.membersErr != nil {
			om = nil
		}
		var be map[string]Entry
		var bm []Member
		if bb, err := c.repo.mergeBases(append([]string{bases[i]}, bases[:i]...)...); err != nil {
			return nil, nil, 0, err
		} else if len(bb) > 0 && depth < 8 {
			if be, bm, _, err = c.virtualBase(id, bb, known, depth+1); err != nil {
				return nil, nil, 0, err
			}
		}
		entries = mergeEntries(be, entries, o.entries)
		if members != nil && om != nil {
			members = mergeMembers(bm, members, om)
		} else {
			members = nil
		}
	}
	return entries, members, unreadable, nil
}

// mergeEntries merges two object sets three ways, per object: a change on
// one side wins, an edit beats a deletion, and two different edits keep
// the one with the smaller hash, so every machine picks the same.
func mergeEntries(base, a, b map[string]Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, oid := range sortedIDs(a, b) {
		be, bok := base[oid]
		ae, aok := a[oid]
		ce, cok := b[oid]
		switch {
		case sameEntry(ae, aok, ce, cok):
		case sameEntry(be, bok, ae, aok):
			ae, aok = ce, cok
		case sameEntry(be, bok, ce, cok):
		case !aok:
			ae, aok = ce, cok
		case cok && ce.SHA256 < ae.SHA256:
			ae = ce
		}
		if aok {
			out[oid] = ae
		}
	}
	return out
}

// notMember explains why this machine's key cannot read the remote head.
func (c *Crypt) notMember(st *State, id *Identity, head string, cause error) error {
	me := id.Member()
	add := fmt.Sprintf("`engram crypt add %s %s`", me.Recipient, me.Label)
	if cause != nil && !errors.Is(cause, errNotListed) && !isNotRecipient(cause) {
		return fmt.Errorf("the remote's members file cannot be read: %v", cause)
	}
	switch {
	case st.Base == "":
		return &NotMemberError{Msg: "this machine's key cannot read the remote: it is not a member of the vault yet, or the remote is not the vault you expect; " +
			"ask a member to run " + add}
	case !containsRecipient(st.members(), me.Recipient):
		return &NotMemberError{Msg: fmt.Sprintf("this machine's key (%s) cannot read the remote and is not the key this vault folder was synced with; "+
			"the identity file %s probably holds another key: point ENGRAM_CRYPT_IDENTITY at the original identity, or ask a member to run %s",
			me.Short(), c.cfg.CryptIdentity, add)}
	}
	if m, err := c.repo.mergeBase(st.Base, head); err == nil && m == head {
		return &NotMemberError{Msg: fmt.Sprintf("this machine's key cannot read the remote: the remote branch went back to commit %s, from before this machine was added; "+
			"the next sync of a member who can read it puts the newer commits back, or a member can run %s", short(head), add)}
	}
	return &NotMemberError{Msg: "this machine's key cannot read the remote: it was most likely removed from the vault's members. " +
		"Its vault keeps everything synced so far and nothing more is synced; to come back, ask a member to run " + add}
}

func containsRecipient(ms []Member, r string) bool {
	_, ok := findMember(ms, r)
	return ok
}

// mergeMembers merges the member lists per key against the merge base:
// a key added on either side is kept, a key removed on either side is
// removed. Without a known base a key on one side only may be an addition
// or a removal, and is treated as removed: nobody gains access by a guess,
// and a member who was dropped that way is added again with
// `engram crypt add`. Labels follow the remote.
func mergeMembers(base, ours, theirs []Member) []Member {
	inBase := map[string]bool{}
	for _, m := range base {
		inBase[m.Recipient] = true
	}
	inOurs := map[string]bool{}
	for _, m := range ours {
		inOurs[m.Recipient] = true
	}
	inTheirs := map[string]bool{}
	for _, m := range theirs {
		inTheirs[m.Recipient] = true
	}
	var out []Member
	for _, m := range theirs {
		if inOurs[m.Recipient] || (base != nil && !inBase[m.Recipient]) {
			out = append(out, m)
		}
	}
	for _, m := range ours {
		if !inTheirs[m.Recipient] && base != nil && !inBase[m.Recipient] {
			out = append(out, m)
		}
	}
	return sortMembers(out)
}

func cloneEntries(m map[string]Entry) map[string]Entry {
	out := make(map[string]Entry, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func sameEntry(a Entry, aok bool, b Entry, bok bool) bool {
	return aok == bok && (!aok || (a.Path == b.Path && a.SHA256 == b.SHA256))
}

// knownBlobs maps blobs this machine decrypted before to their entries, so
// they are not decrypted again.
func knownBlobs(st *State) map[string]Entry {
	known := map[string]Entry{}
	for _, e := range st.Entries {
		if e.Path != "" {
			known[e.Blob] = e
		}
	}
	for _, d := range st.Deferred {
		if d.Base != nil && d.Base.Path != "" {
			known[d.Base.Blob] = *d.Base
		}
	}
	return known
}

// integrate merges the remote head into the vault and records the result.
// mBase holds the objects at the merge base. h is nil when the remote has
// no branch: then the entries stay as they are and only deferred files are
// retried.
func (c *Crypt) integrate(st *State, id *Identity, h *tree, mBase map[string]Entry, members []Member, res *vaultsync.Result) error {
	base3 := cloneEntries(mBase)
	sr, err := scanVault(c.vault)
	if err != nil {
		return err
	}
	vb := st.vaultBase()
	v := localView(vb, sr, c.vault, c.caseInsensitive())
	remote := st.Entries
	var opaque map[string]unusable
	var contents map[string][]byte
	if h != nil {
		remote, opaque, contents = h.entries, h.unusable, h.contents
	}
	// next is the tree the next publish starts from: the remote's, with the
	// objects this vault keeps aside.
	next := cloneEntries(remote)
	deferred := map[string]Deferral{}
	skip := func(oid, reason string) {
		v.unscanned[oid] = reason
		delete(v.local, oid)
	}
	// An object the remote holds that cannot be read here stays in the tree
	// as it is and waits, with the vault keeping what it has.
	for oid, u := range opaque {
		next[oid] = Entry{Blob: u.blob}
		d := Deferral{Path: "(unreadable object " + oid[:8] + ")", Reason: u.reason, Opaque: true}
		if b, ok := vb[oid]; ok {
			bb := b
			d.Base, d.Path = &bb, b.Path
		}
		deferred[oid] = d
		skip(oid, u.reason)
		delete(base3, oid)
	}
	// Deferred and unscanned files: the vault does not hold the base's
	// version, so the merge base for them is what the vault holds. If this
	// machine's base changed one since the merge base and the remote did not,
	// the base's version is kept and the vault left alone, so a deferred file
	// never turns into a rollback or a deletion.
	baseB := st.Entries
	ahead := st.Ahead && h == nil
	keepB := func(oid string) bool {
		if _, isOpaque := opaque[oid]; isOpaque {
			return false
		}
		mb, mok := mBase[oid]
		hb, hok := remote[oid]
		bb, bok := baseB[oid]
		if !bok || !sameEntry(mb, mok, hb, hok) || sameEntry(mb, mok, bb, bok) {
			return false
		}
		for other, e := range next {
			if other != oid && e.Path != "" && fold(e.Path) == fold(bb.Path) {
				return false
			}
		}
		return true
	}
	for oid, d := range st.Deferred {
		if _, isOpaque := opaque[oid]; isOpaque {
			continue
		}
		if keepB(oid) {
			next[oid] = baseB[oid]
			ahead = true
			deferred[oid] = d
			skip(oid, d.Reason)
			continue
		}
		if d.Base == nil {
			delete(base3, oid)
		} else {
			base3[oid] = *d.Base
		}
	}
	for oid := range v.unscanned {
		if _, done := deferred[oid]; !done && keepB(oid) {
			next[oid] = baseB[oid]
			ahead = true
		}
	}
	for oid := range opaque {
		delete(remote, oid)
	}

	pl := merge(base3, remote, v, time.Now())
	safe := map[string]bool{}
	for _, m := range []map[string]Entry{base3, st.Entries, remote, vb} {
		for _, e := range m {
			safe[e.SHA256] = true
		}
	}
	remoteBytes := func(oid string) ([]byte, error) {
		if b, ok := contents[oid]; ok {
			return b, nil
		}
		e := remote[oid]
		_, content, err := c.decryptOne(id, oid, e.Blob)
		return content, err
	}
	a := &applier{
		root:          c.vault,
		stamp:         time.Now().UTC().Format("20060102-150405"),
		skipped:       sr.skipped,
		skippedInodes: sr.skippedInodes,
		hook:          c.hook,
	}
	ap, err := a.apply(pl, v.scan, remoteBytes, safe)
	if len(ap.changed) > 0 {
		res.Changed = true
		defer func() {
			if c.onChanged != nil {
				c.onChanged()
			}
		}()
	}
	if err != nil {
		return err
	}
	for oid, d := range pl.skippedDefers {
		if b, ok := vb[oid]; ok {
			bb := b
			d.Base = &bb
		} else {
			d.Base = nil
		}
		deferred[oid] = d
	}
	for _, f := range ap.failures {
		oid := f.t.id
		if oid == "" && f.t.src == (source{}) {
			// A file the plan removes but that stayed: find its object.
			for bid, l := range v.local {
				if l != nil && l.path == f.t.path {
					oid = bid
				}
			}
		}
		if oid == "" {
			res.Warnings = append(res.Warnings, fmt.Sprintf("could not write %s in this vault (%v); the file it comes from stays where it is", f.t.path, f.err))
			continue
		}
		d := Deferral{Path: f.t.path, Reason: f.err.Error()}
		if b, ok := base3[oid]; ok {
			bb := b
			d.Base = &bb
		}
		deferred[oid] = d
	}
	if n, limit := countDeferred(deferred), c.deferLimit(); n > limit {
		return fmt.Errorf("%d files from the remote could not be written in this vault, more than the limit of %d (%s). "+
			"The files that could be written are in place; the sync state did not move and nothing was published. "+
			"Fix the cause and sync again: the sync continues where it stopped", n, limit, deferralSample(deferred))
	}
	res.Warnings = append(res.Warnings, deferredList(deferred)...)
	res.Conflicts = append(res.Conflicts, pl.conflicts...)
	res.Warnings = append(res.Warnings, pl.warnings...)
	st.addConflicts(pl.conflicts)
	if err := c.hook("pull-before-state"); err != nil {
		return err
	}
	st.Entries, st.Members, st.Deferred, st.Ahead = next, memberLines(members), deferred, ahead
	if h != nil {
		st.Base, st.MembersBlob, st.TreeMembers = h.commit, h.membersBlob, memberLines(h.members)
	}
	if err := saveState(c.dir, st); err != nil {
		return err
	}
	if h != nil {
		if err := c.repo.updateRef(baseRef, h.commit); err != nil {
			return fmt.Errorf("updating %s failed: %w", baseRef, err)
		}
	}
	return c.hook("pull-after-state")
}

func countDeferred(ds map[string]Deferral) int {
	n := 0
	for _, d := range ds {
		if !d.Opaque {
			n++
		}
	}
	return n
}

func deferralSample(ds map[string]Deferral) string {
	var parts []string
	for _, oid := range sortedDeferred(ds) {
		if d := ds[oid]; !d.Opaque && len(parts) < 3 {
			parts = append(parts, fmt.Sprintf("%s: %s", d.Path, d.Reason))
		}
	}
	return "for example " + strings.Join(parts, "; ")
}

// deferredList words the deferred objects for warnings and the doctor.
func deferredList(ds map[string]Deferral) []string {
	var out []string
	for _, oid := range sortedDeferred(ds) {
		d := ds[oid]
		if d.Opaque {
			out = append(out, fmt.Sprintf("not synced in this vault: %s (%s); a member who can read it re-encrypts it on their next sync", d.Path, d.Reason))
			continue
		}
		out = append(out, fmt.Sprintf("not synced in this vault: %s (%s); this vault keeps what it has there, the remote keeps its "+
			"version, and other files sync normally", d.Path, d.Reason))
	}
	return out
}

func sortedDeferred(ds map[string]Deferral) []string {
	var out []string
	for k := range ds {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Reading the remote --------------------------------------------------------------

// tree is one commit of the remote as this machine can read it.
type tree struct {
	commit      string
	entries     map[string]Entry
	contents    map[string][]byte // decrypted contents kept for writing, bounded
	members     []Member
	membersBlob string
	membersErr  error
	// unusable are objects this machine cannot take in: not encrypted to
	// it, not decrypting, or with a path the vault may not hold.
	unusable map[string]unusable
	warnings []string
}

type unusable struct {
	blob, reason string
}

// keepContents bounds the decrypted contents kept in memory for the
// merge; the rest is decrypted again when it is written.
const keepContents = 256 << 20

// readTree lists and decrypts a commit's objects. Objects whose blob this
// machine decrypted before are taken from known.
func (c *Crypt) readTree(id *Identity, commit string, known map[string]Entry) (*tree, error) {
	items, err := c.repo.lsTree(commit)
	if err != nil {
		return nil, err
	}
	t := &tree{commit: commit, entries: map[string]Entry{}, contents: map[string][]byte{}, unusable: map[string]unusable{}}
	var ids, blobs []string
	for _, e := range items {
		if e.kind != "blob" || !isHexOID(e.oid) {
			t.warnings = append(t.warnings, fmt.Sprintf("the remote commit %s holds an unexpected entry %q; ignored", short(commit), e.path))
			continue
		}
		if e.path == membersFile {
			t.membersBlob = e.oid
			continue
		}
		oid := objectID(e.path)
		if oid == "" {
			t.warnings = append(t.warnings, fmt.Sprintf("the remote commit %s holds an unexpected file %q; ignored", short(commit), e.path))
			continue
		}
		if k, ok := known[e.oid]; ok {
			t.entries[oid] = k
			continue
		}
		ids = append(ids, oid)
		blobs = append(blobs, e.oid)
	}
	if t.membersBlob == "" {
		t.membersErr = errors.New("the remote commit has no members file")
	} else {
		t.members, t.membersErr = c.readMembers(id, t.membersBlob)
	}
	if err := c.decryptMany(id, ids, blobs, t); err != nil {
		return nil, err
	}
	// Two objects for one path: the first by id keeps it, the other waits.
	byPath := map[string]string{}
	for _, oid := range sortedIDs(t.entries) {
		k := fold(t.entries[oid].Path)
		if first, dup := byPath[k]; dup {
			t.unusable[oid] = unusable{blob: t.entries[oid].Blob, reason: "object " + first[:8] + " has the same path"}
			delete(t.entries, oid)
			delete(t.contents, oid)
			continue
		}
		byPath[k] = oid
	}
	return t, nil
}

func (c *Crypt) readMembers(id *Identity, blob string) ([]Member, error) {
	raw, err := c.repo.catBatch([]string{blob}, maxMembersBytes)
	if err != nil {
		return nil, err
	}
	plain, err := decrypt(raw[0], id.age)
	if err != nil {
		return nil, err
	}
	return unpackMembers(plain)
}

// decryptBatch bounds how much ciphertext is read from git at once.
const decryptBatch = 64 << 20

// decryptMany decrypts objects in parallel into t.
func (c *Crypt) decryptMany(id *Identity, ids, blobs []string, t *tree) error {
	kept := int64(0)
	for start := 0; start < len(ids); start += 64 {
		end := min(start+64, len(ids))
		raws, err := c.repo.catBatch(blobs[start:end], 2*maxPlain)
		if err != nil {
			return err
		}
		n := end - start
		entries := make([]Entry, n)
		contents := make([][]byte, n)
		errs := make([]error, n)
		parallel(n, func(i int) {
			plain, err := decrypt(raws[i], id.age)
			raws[i] = nil
			if err != nil {
				errs[i] = err
				return
			}
			p, to, content, err := unpackEnvelope(ids[start+i], plain)
			if err != nil {
				errs[i] = err
				return
			}
			entries[i] = Entry{Path: p, SHA256: sha256Hex(content), Blob: blobs[start+i], To: to}
			contents[i] = content
		})
		c.Decrypted.Add(int64(n))
		for i := range n {
			oid := ids[start+i]
			if errs[i] != nil {
				reason := "it does not decrypt here: " + errs[i].Error()
				if isNotRecipient(errs[i]) {
					reason = "it is not encrypted to this machine's key"
				}
				t.unusable[oid] = unusable{blob: blobs[start+i], reason: reason}
				continue
			}
			t.entries[oid] = entries[i]
			if kept+int64(len(contents[i])) <= keepContents {
				t.contents[oid] = contents[i]
				kept += int64(len(contents[i]))
			}
		}
	}
	return nil
}

// decryptOne decrypts one object.
func (c *Crypt) decryptOne(id *Identity, oid, blob string) (Entry, []byte, error) {
	raws, err := c.repo.catBatch([]string{blob}, 2*maxPlain)
	if err != nil {
		return Entry{}, nil, err
	}
	plain, err := decrypt(raws[0], id.age)
	if err != nil {
		return Entry{}, nil, fmt.Errorf("object %s: %w", oid, err)
	}
	c.Decrypted.Add(1)
	p, to, content, err := unpackEnvelope(oid, plain)
	if err != nil {
		return Entry{}, nil, err
	}
	return Entry{Path: p, SHA256: sha256Hex(content), Blob: blob, To: to}, content, nil
}

func parallel(n int, f func(i int)) {
	workers := min(runtime.GOMAXPROCS(0), n)
	if workers <= 1 {
		for i := range n {
			f(i)
		}
		return
	}
	var next atomic.Int64
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= n {
					return
				}
				f(i)
			}
		}()
	}
	wg.Wait()
}
