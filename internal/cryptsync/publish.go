package cryptsync

import (
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/text/unicode/norm"

	"github.com/noaahh/engram/internal/vaultsync"
)

// pendingFile is an object to encrypt. blob is set instead of disk for an
// object re-encrypted from its own ciphertext: one this vault does not hold
// as the entries say (deferred or unscanned).
type pendingFile struct {
	id, path, disk, hash, blob string
}

// changes compares the vault with the entries and returns what a push
// publishes: the objects to encrypt, the ids to drop, the entries kept as
// they are, and warnings. An entry not encrypted to the member set named by
// digest is encrypted again; with all set, every entry is.
func (c *Crypt) changes(st *State, all bool, digest string) ([]pendingFile, []string, map[string]Entry, []string, error) {
	sr, err := scanVault(c.vault)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	warnings := sr.warnings
	v := localView(st.vaultBase(), sr, c.vault, c.caseInsensitive())
	keep := map[string]Entry{}
	var todo []pendingFile
	var dropped []string
	fromBlob := func(oid string, b Entry) {
		if b.Path != "" && (all || b.To != digest) {
			todo = append(todo, pendingFile{id: oid, path: b.Path, hash: b.SHA256, blob: b.Blob})
		} else {
			keep[oid] = b
		}
	}
	for _, oid := range sortedIDs(st.Entries) {
		b := st.Entries[oid]
		if _, deferred := st.Deferred[oid]; deferred {
			fromBlob(oid, b)
			continue
		}
		if reason := v.unscanned[oid]; reason != "" {
			fromBlob(oid, b)
			if !hasWarningFor(warnings, b.Path) {
				warnings = append(warnings, fmt.Sprintf("not synced: %s (%s); remote version kept unchanged", b.Path, reason))
			}
			continue
		}
		l := v.local[oid]
		switch {
		case l == nil:
			dropped = append(dropped, oid)
		case l.path == b.Path && l.hash == b.SHA256 && !all && b.To == digest:
			keep[oid] = b
		default:
			todo = append(todo, pendingFile{id: oid, path: l.path, disk: v.scan[l.path].disk, hash: l.hash})
		}
	}
	taken := map[string]bool{}
	for _, e := range keep {
		if e.Path != "" {
			taken[fold(e.Path)] = true
		}
	}
	for _, f := range todo {
		if f.blob != "" {
			taken[fold(f.path)] = true
		}
	}
	var out []pendingFile
	stamp := time.Now().UTC().Format("20060102-150405")
	// rename gives a file that cannot be published under its own name a
	// conflict copy name, in the vault, so both files survive on every machine.
	rename := func(f pendingFile, why string) (pendingFile, bool) {
		name := conflictName(f.path, stamp, func(c string) bool {
			_, inScan := v.scan[c]
			return taken[fold(c)] || inScan
		})
		// The file stays in its folder as this file system spells it.
		disk := name
		if dir := path.Dir(f.disk); norm.NFC.String(dir) == path.Dir(name) {
			disk = path.Join(dir, path.Base(name))
		}
		if err := renameNoReplace(filepath.Join(c.vault, filepath.FromSlash(f.disk)), filepath.Join(c.vault, filepath.FromSlash(disk))); err != nil {
			warnings = append(warnings, fmt.Sprintf("not synced: %s %s and could not be renamed: %v", f.disk, why, err))
			return f, false
		}
		warnings = append(warnings, fmt.Sprintf("%s %s; renamed it to %s so both survive on every machine", f.disk, why, name))
		taken[fold(name)] = true
		f.path, f.disk = name, disk
		return f, true
	}
	add := func(f pendingFile) {
		if f.blob != "" {
			out = append(out, f)
			return
		}
		if !taken[fold(f.path)] {
			taken[fold(f.path)] = true
			out = append(out, f)
			return
		}
		// Two files whose names differ only in case cannot both live on a
		// case-insensitive machine: the later one is renamed.
		if f, ok := rename(f, "differs only in case from another file"); ok {
			out = append(out, f)
		}
	}
	for _, f := range todo {
		add(f)
	}
	for _, p := range v.newFiles {
		add(pendingFile{id: newID(), path: p, disk: v.scan[p].disk, hash: v.scan[p].hash})
	}
	// A file whose name equals another's in NFC, which only a file system
	// that keeps Unicode spellings apart holds, is renamed the same way.
	for _, tw := range sr.twins {
		f := pendingFile{id: newID(), path: tw.logical, disk: tw.disk, hash: tw.hash}
		if f, ok := rename(f, "has the same name as "+tw.other+" up to Unicode normalization"); ok {
			out = append(out, f)
		}
	}
	return out, dropped, keep, warnings, nil
}

func hasWarningFor(warnings []string, p string) bool {
	for _, w := range warnings {
		if strings.Contains(w, p) {
			return true
		}
	}
	return false
}

// publish encrypts what changed, commits it on top of the base and pushes
// it without force. head is the remote head the pull saw, "" when the
// remote has no branch.
func (c *Crypt) publish(st *State, id *Identity, head string, res *vaultsync.Result, o opts) error {
	members := st.members()
	if o.editMembers != nil {
		members = o.editMembers(slices.Clone(members))
	}
	if len(members) > maxMembers {
		return fmt.Errorf("a vault holds at most %d members", maxMembers)
	}
	me := id.Member()
	if _, ok := findMember(members, me.Recipient); !ok {
		return &NotMemberError{Msg: fmt.Sprintf("this machine's key (%s) is not a member of the vault; writes stay local. "+
			"Ask a member to run `engram crypt add %s %s`", me.Short(), me.Recipient, me.Label)}
	}
	digest := setDigest(members)
	todo, dropped, keep, warnings, err := c.changes(st, o.reencrypt, digest)
	res.Warnings = append(res.Warnings, warnings...)
	if err != nil {
		return err
	}
	lines := memberLines(members)
	membersChanged := st.MembersBlob == "" || o.reencrypt || !slices.Equal(lines, st.TreeMembers)
	if len(todo) == 0 && len(dropped) == 0 && !membersChanged && !st.Ahead && len(st.Merged) == 0 {
		return c.pushBase(st, head, res)
	}
	recipients, err := recipientsOf(members)
	if err != nil {
		return err
	}
	var fromBlob []string
	for _, f := range todo {
		if f.blob != "" {
			fromBlob = append(fromBlob, f.blob)
		}
	}
	raws, err := c.repo.catBatch(fromBlob, 2*maxPlain)
	if err != nil {
		return err
	}
	rawOf := map[string][]byte{}
	for i, b := range fromBlob {
		rawOf[b] = raws[i]
	}
	blobs := make([][]byte, len(todo))
	entries := make([]Entry, len(todo))
	errs := make([]error, len(todo))
	parallel(len(todo), func(i int) {
		f := todo[i]
		var data []byte
		if f.blob != "" {
			plain, err := decrypt(rawOf[f.blob], id.age)
			if err == nil {
				_, _, data, err = unpackEnvelope(f.id, plain)
			}
			if err != nil {
				errs[i] = fmt.Errorf("re-encrypting %s: %w", f.path, err)
				return
			}
		} else {
			b, err := readNoFollow(filepath.Join(c.vault, filepath.FromSlash(f.disk)))
			if err != nil || sha256Hex(b) != f.hash {
				errs[i] = changedf("%s was edited", f.path)
				return
			}
			data = b
		}
		if err := CheckPath(f.path); err != nil {
			errs[i] = fmt.Errorf("refusing to publish invalid path %q: %v", f.path, err)
			return
		}
		enc, err := encrypt(packEnvelope(f.id, f.path, digest, data), recipients)
		if err != nil {
			errs[i] = err
			return
		}
		blobs[i] = enc
		entries[i] = Entry{Path: f.path, SHA256: sha256Hex(data), To: digest}
	})
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	c.Encrypted.Add(int64(len(todo)))
	if membersChanged {
		mc, err := encrypt(packMembers(members), recipients)
		if err != nil {
			return err
		}
		blobs = append(blobs, mc)
	}
	if err := c.hook("push-after-encrypt"); err != nil {
		return err
	}
	oids, err := c.repo.writeBlobs(blobs)
	if err != nil {
		return err
	}
	next := map[string]Entry{}
	for k, e := range keep {
		next[k] = e
	}
	for i, f := range todo {
		e := entries[i]
		e.Blob = oids[i]
		next[f.id] = e
	}
	membersBlob := st.MembersBlob
	if membersChanged {
		membersBlob = oids[len(oids)-1]
	}
	files := map[string]string{membersFile: membersBlob}
	for k, e := range next {
		files[objectPath(k)] = e.Blob
	}
	tree, err := c.repo.writeTree(files)
	if err != nil {
		return err
	}
	if st.Base != "" && len(st.Merged) == 0 {
		if baseTree, err := c.repo.treeOf(st.Base); err == nil && baseTree == tree {
			return c.pushBase(st, head, res)
		}
	}
	var parents []string
	if st.Base != "" {
		parents = append(parents, st.Base)
	}
	parents = append(parents, st.Merged...)
	commit, err := c.repo.commitTree(tree, parents...)
	if err != nil {
		return err
	}
	if err := c.hook("push-after-commit"); err != nil {
		return err
	}
	if err := c.repo.push(commit); err != nil {
		return err
	}
	res.Committed, res.Pushed = true, true
	if err := c.hook("push-after-push"); err != nil {
		return err
	}
	st.Base, st.Entries, st.Members = commit, next, lines
	st.MembersBlob, st.TreeMembers, st.Ahead, st.Merged = membersBlob, lines, false, nil
	for oid := range st.Deferred {
		if _, ok := next[oid]; !ok {
			delete(st.Deferred, oid)
		}
	}
	if err := saveState(c.dir, st); err != nil {
		return err
	}
	if err := c.repo.updateRef(baseRef, commit); err != nil {
		return fmt.Errorf("updating %s failed: %w", baseRef, err)
	}
	c.setPush("")
	return nil
}

// pushBase pushes the base when nothing new is to be committed but the
// remote lacks it, as after the remote branch was deleted.
func (c *Crypt) pushBase(st *State, head string, res *vaultsync.Result) error {
	if st.Base != "" && head != st.Base {
		if err := c.repo.push(st.Base); err != nil {
			return err
		}
		res.Pushed = true
	}
	c.setPush("")
	return nil
}
