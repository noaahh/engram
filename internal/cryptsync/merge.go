package cryptsync

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/noaahh/engram/internal/fsutil"
	"github.com/noaahh/engram/internal/vaultsync"
)

// localFile is where a base object's file is in the vault now.
type localFile struct{ path, hash string }

// view is the vault compared with the base: for every base id the file it
// is now (nil when deleted), base ids whose files were skipped by the scan
// or whose absence could not be verified, and the files no base id accounts for.
type view struct {
	local     map[string]*localFile
	unscanned map[string]string
	newFiles  []string
	scan      scan
	// ci is set when the vault's file system holds names that differ only
	// in case as one file.
	ci bool
}

// localView matches vault files to base objects. A file at its base path is
// that object; failing that, a file whose path differs only in case (a
// rename of the case, or on a case-insensitive file system only folder
// case that the file system kept). Everything else is deleted (only when
// verifiably absent with a readable parent), unscanned (kept unchanged), or
// new.
//
// On a case-insensitive file system the scan is re-keyed so that logical
// paths follow the spelling already in the base: a file that differs only
// in folder case is the same file, and a new file in such a folder takes
// the base's folder spelling.
func localView(base map[string]Entry, sr scanResult, root string, ci bool) view {
	s := scan{}
	for p, f := range sr.files {
		s[p] = f
	}
	ids := sortedIDs(base)
	local := map[string]*localFile{}
	claimed := map[string]bool{}
	for _, id := range ids {
		b := base[id]
		if f, ok := s[b.Path]; ok && !claimed[b.Path] {
			local[id] = &localFile{b.Path, f.hash}
			claimed[b.Path] = true
		}
	}
	unclaimedByFold := func() map[string]string {
		m := map[string]string{}
		for _, p := range s.paths() {
			if !claimed[p] {
				if _, ok := m[fold(p)]; !ok {
					m[fold(p)] = p
				}
			}
		}
		return m
	}
	byFold := unclaimedByFold()
	for _, id := range ids {
		b := base[id]
		if local[id] != nil {
			continue
		}
		p, ok := byFold[fold(b.Path)]
		if !ok || claimed[p] {
			continue
		}
		f := s[p]
		if ci && sameDirFold(p, b.Path) {
			delete(s, p)
			s[b.Path] = f
			p = b.Path
		}
		local[id] = &localFile{p, f.hash}
		claimed[p] = true
	}
	unscanned := map[string]string{}
	for _, id := range ids {
		if local[id] != nil {
			continue
		}
		b := base[id]
		if root != "" {
			if absent, reason := isVerifiablyAbsent(root, b.Path, sr); !absent {
				unscanned[id] = reason
			}
		} else if reason, ok := sr.skipped[b.Path]; ok {
			unscanned[id] = reason
		} else if reason, ok := sr.skipped[fold(b.Path)]; ok {
			unscanned[id] = reason
		}
	}
	// A file is never matched to a missing object by its content: two files
	// with the same bytes are not the same file, and a match would move a
	// teammate's edit of one into the other. A rename made outside engram is
	// published as a deletion and a new file.
	var fresh []string
	for _, p := range s.paths() {
		if !claimed[p] {
			fresh = append(fresh, p)
		}
	}
	if ci {
		spell := dirSpellings(base)
		for i, p := range fresh {
			q := respell(p, spell)
			if q == p {
				continue
			}
			if _, taken := s[q]; taken {
				continue
			}
			s[q] = s[p]
			delete(s, p)
			fresh[i] = q
		}
		sort.Strings(fresh)
	}
	return view{local: local, unscanned: unscanned, newFiles: fresh, scan: s, ci: ci}
}

// dirSpellings maps each folded folder prefix in the base to its spelling.
func dirSpellings(base map[string]Entry) map[string]string {
	m := map[string]string{}
	paths := make([]string, 0, len(base))
	for _, e := range base {
		paths = append(paths, e.Path)
	}
	sort.Strings(paths)
	for _, p := range paths {
		dir := path.Dir(p)
		for dir != "." {
			if _, ok := m[fold(dir)]; !ok {
				m[fold(dir)] = dir
			}
			dir = path.Dir(dir)
		}
	}
	return m
}

func respell(p string, spell map[string]string) string {
	parts := strings.Split(p, "/")
	prefix := ""
	for i, c := range parts[:len(parts)-1] {
		cand := c
		if i > 0 {
			cand = prefix + "/" + c
		}
		if s, ok := spell[fold(cand)]; ok {
			prefix = s
		} else {
			prefix = cand
		}
	}
	if prefix == "" {
		return p
	}
	return prefix + "/" + parts[len(parts)-1]
}

func sortedIDs(ms ...map[string]Entry) []string {
	seen := map[string]bool{}
	var ids []string
	for _, m := range ms {
		for id := range m {
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
	}
	sort.Strings(ids)
	return ids
}

// source says where a target's bytes come from: the decrypted remote object
// with this id, or the vault file at this logical path.
type source struct {
	remote string
	local  string
}

// target is one file of the merged vault.
type target struct {
	path string
	hash string
	src  source
	// id is the object the file belongs to, "" for a file that gets a new
	// id when it is published (a new file or a conflict copy).
	id string
	// prio orders placement: 1 for paths the remote decided, which are
	// unique among themselves, 2 for paths kept from the local side, 3 for
	// new local files, 4 for conflict copies. A later target that lands on
	// a path already taken by different bytes moves to a conflict copy.
	prio int
	// prevLocal is the scan path where this object currently lives in the
	// vault, if any. If writing the target to its new path fails (for example
	// a remote rename into an unwritable folder), prevLocal is pinned so the
	// existing vault file is left where it is.
	prevLocal string
}

// plan is the merged vault and what to tell the user about it.
type plan struct {
	targets   []target
	conflicts []vaultsync.ConflictRecord
	warnings  []string
	// skippedDefers are objects the remote changed whose vault file the
	// scan could not read; they wait, as deferrals, until it can.
	skippedDefers map[string]Deferral
}

func (p *plan) deferObject(id string, d Deferral) {
	if p.skippedDefers == nil {
		p.skippedDefers = map[string]Deferral{}
	}
	p.skippedDefers[id] = d
}

// conflictRequest asks for bytes to be kept next to near under a new name.
type conflictRequest struct {
	near string
	hash string
	src  source
	// owner is the note the conflict is about, for the record.
	owner string
}

// merge decides the merged vault from the base, the remote and the vault,
// three ways, on decrypted hashes. Nothing is decided on ciphertext. The
// rules follow engram's git sync: a change on one side wins, the same
// change on both sides is one change, two different changes keep the
// remote version at the path and the local version as a conflict copy, and
// an edit or rename beats a delete in either direction so no text is lost.
func merge(base, remote map[string]Entry, v view, now time.Time) plan {
	var p plan
	var targets []target
	var requests []conflictRequest
	localIDs := map[string]Entry{}
	for id, l := range v.local {
		if l != nil {
			localIDs[id] = Entry{}
		}
	}
	for _, id := range sortedIDs(base, remote, localIDs) {
		b, inB := base[id]
		r, inR := remote[id]
		l := v.local[id]
		switch {
		case !inB && !inR:
			// An object this vault holds that neither the merge base nor the
			// remote has: this machine created it after the merge base.
			if v.unscanned[id] == "" {
				targets = append(targets, target{path: l.path, hash: l.hash, src: source{local: l.path}, id: id, prio: 2, prevLocal: l.path})
			}
		case !inB && inR && v.unscanned[id] != "":
			p.deferObject(id, Deferral{Path: r.Path, Reason: v.unscanned[id]})
		case !inB && inR && l != nil:
			// Both sides hold the object but no common version of it is
			// known: the remote version takes the path and different local
			// bytes are kept as a conflict copy.
			targets = append(targets, target{path: r.Path, hash: r.SHA256, src: source{remote: id}, id: id, prio: 1, prevLocal: l.path})
			if l.hash != r.SHA256 {
				requests = append(requests, conflictRequest{near: r.Path, hash: l.hash, src: source{local: l.path}, owner: r.Path})
			}
		case !inB && inR:
			targets = append(targets, target{path: r.Path, hash: r.SHA256, src: source{remote: id}, id: id, prio: 1})
		case inB && !inR:
			if v.unscanned[id] != "" {
				continue // local file was skipped by scan; do not touch it
			}
			if l == nil || (l.path == b.Path && l.hash == b.SHA256) {
				continue // deleted on both sides, or deleted remotely and untouched here
			}
			targets = append(targets, target{path: l.path, hash: l.hash, src: source{local: l.path}, id: id, prio: 2, prevLocal: l.path})
			p.warnings = append(p.warnings, fmt.Sprintf("%s was deleted on another machine; kept the local version", l.path))
		default:
			if reason := v.unscanned[id]; reason != "" {
				if r.Path != b.Path || r.SHA256 != b.SHA256 {
					bb := b
					p.deferObject(id, Deferral{Base: &bb, Path: r.Path, Reason: reason})
				}
				continue
			}
			if l == nil {
				if r.Path == b.Path && r.SHA256 == b.SHA256 {
					continue // deleted here, untouched remotely: the delete wins
				}
				targets = append(targets, target{path: r.Path, hash: r.SHA256, src: source{remote: id}, id: id, prio: 1})
				p.warnings = append(p.warnings, fmt.Sprintf("%s was deleted here but changed on another machine; kept the remote version", r.Path))
				continue
			}
			// Paths and contents merge independently.
			chosen := r.Path
			switch {
			case l.path == b.Path:
				chosen = r.Path
			case r.Path == b.Path:
				chosen = l.path
			case l.path == r.Path:
				chosen = l.path
			default:
				p.warnings = append(p.warnings, fmt.Sprintf("%s was renamed differently on two machines; kept the remote name %s", l.path, r.Path))
			}
			prio := 2
			if chosen == r.Path {
				prio = 1
			}
			switch {
			case l.hash == b.SHA256 || l.hash == r.SHA256:
				if l.hash == r.SHA256 && chosen == l.path {
					targets = append(targets, target{path: chosen, hash: l.hash, src: source{local: l.path}, id: id, prio: prio, prevLocal: l.path})
				} else {
					targets = append(targets, target{path: chosen, hash: r.SHA256, src: source{remote: id}, id: id, prio: prio, prevLocal: l.path})
				}
			case r.SHA256 == b.SHA256:
				targets = append(targets, target{path: chosen, hash: l.hash, src: source{local: l.path}, id: id, prio: prio, prevLocal: l.path})
			default:
				targets = append(targets, target{path: chosen, hash: r.SHA256, src: source{remote: id}, id: id, prio: prio, prevLocal: l.path})
				requests = append(requests, conflictRequest{near: chosen, hash: l.hash, src: source{local: l.path}, owner: chosen})
			}
		}
	}
	for _, f := range v.newFiles {
		targets = append(targets, target{path: f, hash: v.scan[f].hash, src: source{local: f}, prio: 3, prevLocal: f})
	}

	occupied := map[string]string{} // folded scan path -> first logical path
	for _, sp := range v.scan.paths() {
		if _, ok := occupied[fold(sp)]; !ok {
			occupied[fold(sp)] = sp
		}
	}
	// occupant is the vault file at p on this file system. On a
	// case-sensitive one, a name that differs only in case is another file.
	occupant := func(p string) (string, bool) {
		if !v.ci {
			occ, ok := occupied[fold(p)]
			return occ, ok
		}
		_, ok := v.scan[p]
		return p, ok
	}
	remoteFolds := map[string]bool{}
	for _, e := range remote {
		remoteFolds[fold(e.Path)] = true
	}
	placed := map[string]*target{}
	// Two targets whose names fold the same are one file on a
	// case-insensitive machine, so only one keeps the name. Equal bytes
	// under that name are one file where the file system holds both names
	// as one, or the name is spelled the same; on a case-sensitive file
	// system two names are two files, and the later one is kept as a
	// conflict copy even with equal bytes.
	sameFile := func(e *target, p, hash string) bool {
		return e.hash == hash && (v.ci || e.path == p)
	}
	place := func(t target) (ok, dup bool) {
		k := fold(t.path)
		if e, taken := placed[k]; taken {
			return false, sameFile(e, t.path, t.hash)
		}
		tt := t
		placed[k] = &tt
		return true, false
	}
	sort.SliceStable(targets, func(i, j int) bool {
		if targets[i].prio != targets[j].prio {
			return targets[i].prio < targets[j].prio
		}
		return targets[i].path < targets[j].path
	})
	for _, t := range targets {
		// Local bytes only ever go to a path no vault file occupies, or stay
		// where they are, so writing them can never overwrite something that
		// is not yet safe elsewhere. A rename the remote made to an occupied
		// path therefore keeps the local bytes as a conflict copy.
		if t.src.local != "" && t.src.local != t.path {
			if occ, ok := occupant(t.path); ok && occ != t.src.local && v.scan[occ].hash != t.hash {
				requests = append(requests, conflictRequest{near: t.path, hash: t.hash, src: t.src, owner: t.path})
				continue
			}
		}
		ok, dup := place(t)
		if ok || dup {
			continue
		}
		requests = append(requests, conflictRequest{near: t.path, hash: t.hash, src: t.src, owner: placed[fold(t.path)].path})
	}

	stamp := now.UTC().Format("20060102-150405")
	for _, rq := range requests {
		name := reuseConflictCopy(rq, v)
		if e, ok := placed[fold(name)]; name != "" && ok && !sameFile(e, name, rq.hash) {
			// Another target took that name, the remote one for example.
			name = ""
		}
		if name == "" {
			name = conflictName(rq.near, stamp, func(c string) bool {
				k := fold(c)
				_, inPlaced := placed[k]
				_, inScan := occupied[k]
				return inPlaced || inScan || remoteFolds[k]
			})
		}
		if ok, dup := place(target{path: name, hash: rq.hash, src: rq.src, prio: 4}); !ok && !dup {
			// Cannot happen: the name was chosen to be free.
			panic("conflict copy name collision: " + name)
		}
		p.conflicts = append(p.conflicts, vaultsync.ConflictRecord{Path: rq.owner, ConflictCopy: name, At: now.UTC().Format("2006-01-02 15:04") + " UTC"})
		p.warnings = append(p.warnings, fmt.Sprintf("encrypted sync conflict on %s; kept the remote version and preserved the local copy as %s", rq.owner, name))
	}
	// A file whose name another target uses as a folder cannot exist next to
	// it on any machine. The file is renamed, whichever side it came from,
	// to a name that depends only on its own, so machines that resolve the
	// same clash concurrently agree.
	dirs := map[string]bool{}
	for _, t := range placed {
		for d := path.Dir(t.path); d != "."; d = path.Dir(d) {
			dirs[fold(d)] = true
		}
	}
	var clashed []string
	for k := range placed {
		if dirs[k] {
			clashed = append(clashed, k)
		}
	}
	sort.Strings(clashed)
	for _, k := range clashed {
		t := *placed[k]
		delete(placed, k)
		name := conflictName(t.path, "file", func(c string) bool {
			kc := fold(c)
			_, inPlaced := placed[kc]
			_, inScan := occupied[kc]
			return inPlaced || inScan || remoteFolds[kc] || dirs[kc]
		})
		t.path = name
		placed[fold(name)] = &t
		p.conflicts = append(p.conflicts, vaultsync.ConflictRecord{Path: path.Dir(name), ConflictCopy: name, At: now.UTC().Format("2006-01-02 15:04") + " UTC"})
		p.warnings = append(p.warnings, fmt.Sprintf("%s is a file on one machine and a folder on another; renamed the file to %s", k, name))
	}
	for _, t := range placed {
		p.targets = append(p.targets, *t)
	}
	sort.Slice(p.targets, func(i, j int) bool { return p.targets[i].path < p.targets[j].path })
	return p
}

// reuseConflictCopy finds a conflict copy an interrupted sync already wrote:
// a new file next to near, named like one, holding the same bytes.
func reuseConflictCopy(rq conflictRequest, v view) string {
	dir, name := path.Split(rq.near)
	suffix := fsutil.Suffix(name)
	stem := strings.TrimSuffix(name, suffix)
	for _, f := range v.newFiles {
		fdir, fname := path.Split(f)
		if fdir != dir || v.scan[f].hash != rq.hash || !strings.HasSuffix(fname, suffix) {
			continue
		}
		i := strings.LastIndex(fname, ".conflict-")
		if i <= 0 || !strings.HasPrefix(stem, fname[:i]) {
			continue
		}
		if conflictTag.MatchString(strings.TrimSuffix(fname[i+len(".conflict-"):], suffix)) {
			return f
		}
	}
	return ""
}

var conflictTag = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}(-[0-9]+)?$`)

// conflictName is "<dir>/<stem>.conflict-<tag>[-n]<suffix>", the name
// engram's git sync gives a conflict copy, made unique against taken. The
// stem is shortened, at a character boundary, when the name would pass the
// length limits.
func conflictName(near, tag string, taken func(string) bool) string {
	dir, name := path.Split(near)
	suffix := fsutil.Suffix(name)
	stem := strings.TrimSuffix(name, suffix)
	for n := 0; ; n++ {
		t := tag
		if n > 0 {
			t = fmt.Sprintf("%s-%d", tag, n)
		}
		tail := ".conflict-" + t + suffix
		d := dir
		for d != "" && len(d)+1+len(tail) > maxPathBytes {
			parent := path.Dir(strings.TrimSuffix(d, "/"))
			if parent == "." || parent == "/" {
				d = ""
			} else {
				d = parent + "/"
			}
		}
		room := min(maxSegmentBytes-len(tail), maxPathBytes-len(d)-len(tail))
		c := d + truncateUTF8(stem, room) + tail
		if !taken(c) && CheckPath(c) == nil {
			return c
		}
	}
}

// truncateUTF8 shortens s to at most n bytes without splitting a character,
// keeping the result in NFC.
func truncateUTF8(s string, n int) string {
	if n <= 0 {
		return "x"
	}
	for len(s) > n {
		_, size := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-size]
		s = norm.NFC.String(s)
	}
	if s == "" {
		return "x"
	}
	return s
}
