package cryptsync

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/text/unicode/norm"

	"github.com/noaahh/engram/internal/fsutil"
	"github.com/noaahh/engram/internal/vault"
)

// scanResult is the vault's content: every regular file whose path has no
// segment starting with a dot, found without following symlinks.
type scanResult struct {
	files    map[string]scanFile // by NFC path
	dirs     map[string]string   // NFC folder path -> spelling on disk
	skipped  []string            // paths that could not be read; their objects stay
	warnings []string
}

type scanFile struct{ disk, hash string }

func (sr *scanResult) protected(p string) bool {
	return slices.ContainsFunc(sr.skipped, func(s string) bool { return p == s || strings.HasPrefix(p, s+"/") })
}

func scanVault(root string) (*scanResult, error) {
	sr := &scanResult{files: map[string]scanFile{}, dirs: map[string]string{}}
	skip := func(disk, reason string) {
		sr.skipped = append(sr.skipped, norm.NFC.String(disk))
		sr.warnings = append(sr.warnings, fmt.Sprintf("not synced: %s (%s); its object is kept", disk, reason))
	}
	var walk func(rel string) error
	walk = func(rel string) error {
		entries, err := os.ReadDir(filepath.Join(root, rel))
		if err != nil && rel != "" {
			skip(rel, err.Error())
			return nil
		}
		for _, e := range entries {
			disk := path.Join(rel, e.Name())
			p := norm.NFC.String(disk)
			if strings.HasPrefix(e.Name(), ".") {
				continue
			}
			if e.IsDir() {
				sr.dirs[p] = disk
				walk(disk)
				continue
			}
			err := CheckPath(p)
			var data []byte
			if !e.Type().IsRegular() {
				err = errors.New("not a regular file")
			} else if err == nil {
				data, err = vault.ReadRegularFile(filepath.Join(root, disk), maxFileBytes)
			}
			if _, dup := sr.files[p]; dup && err == nil {
				err = errors.New("same name as another file up to Unicode normalization")
			}
			if err != nil {
				skip(disk, err.Error())
			} else {
				sr.files[p] = scanFile{disk: disk, hash: sha(data)}
			}
		}
		return err
	}
	return sr, walk("")
}

// diskPath is how this vault spells p: the spelling of the file or of its
// deepest folder the scan found, else p itself.
func (s *session) diskPath(p string) string {
	if f, ok := s.scan.files[p]; ok {
		return f.disk
	}
	for dir := path.Dir(p); dir != "."; dir = path.Dir(dir) {
		if disk, ok := s.scan.dirs[dir]; ok {
			return disk + strings.TrimPrefix(p, dir)
		}
	}
	return p
}

// mirrorOut encrypts every vault file whose hash differs from the index into
// its object, removes the objects of indexed files no longer in the vault,
// and commits.
func (s *session) mirrorOut() {
	sr, err := scanVault(s.c.vault)
	check(err)
	s.scan = sr
	for _, w := range sr.warnings {
		s.warn("%s", w)
	}
	changed, gone := s.idx.pending(sr)
	for _, p := range changed {
		data, err := vault.ReadRegularFile(filepath.Join(s.c.vault, sr.files[p].disk), maxFileBytes)
		if err != nil {
			continue // changed since the scan; the next sync takes it
		}
		obj := s.kr.objectPath(p)
		check(os.MkdirAll(filepath.Dir(filepath.Join(s.c.dir, obj)), 0o700))
		check(os.WriteFile(filepath.Join(s.c.dir, obj), encrypt(packObject(p, data), s.kr.newest().Recipient()), 0o600))
		s.idx.Entries[p] = entry{Hash: sha(data), Obj: obj}
	}
	for _, p := range gone {
		os.Remove(filepath.Join(s.c.dir, s.idx.Entries[p].Obj))
		delete(s.idx.Entries, p)
	}
	s.commit()
	s.idx.Head = s.c.head()
	s.c.saveIndex(s.idx)
}

// pending lists the vault files whose hash differs from the index and the
// indexed files gone from the vault, except those the scan could not read.
func (idx *index) pending(sr *scanResult) (changed, gone []string) {
	for p, f := range sr.files {
		if idx.Entries[p].Hash != f.hash {
			changed = append(changed, p)
		}
	}
	for p := range idx.Entries {
		if _, ok := sr.files[p]; !ok && !sr.protected(p) {
			gone = append(gone, p)
		}
	}
	return changed, gone
}

// mirrorIn writes into the vault every object that changed between from
// (all of them when from is empty) and HEAD, and every object waiting for
// a retry. Deletions go first, so a name freed by a rename can be taken.
func (s *session) mirrorIn(from string) {
	c := s.c
	to := c.head()
	out, err := c.git("diff", "--name-only", "-z", "--no-renames", from, to, "--", "o")
	if from == "" || err != nil {
		out = c.must("ls-files", "-z", "--", "o")
	}
	names := slices.Compact(slices.Sorted(slices.Values(append(strings.Split(out, "\x00"), s.idx.Retry...))))
	s.idx.Retry = nil
	byObj := map[string]string{}
	for p, e := range s.idx.Entries {
		byObj[e.Obj] = p
	}
	for _, gone := range []bool{true, false} {
		for _, obj := range names {
			cipher, err := os.ReadFile(filepath.Join(c.dir, obj))
			switch {
			case obj == "" || gone != errors.Is(err, fs.ErrNotExist):
			case gone && byObj[obj] != "":
				s.remove(byObj[obj], obj)
			case !gone:
				check(err)
				if p, content, err := s.openObject(obj, cipher); err != nil {
					s.warn("object %s skipped: %v", obj, err)
				} else {
					s.apply(p, obj, content)
				}
			}
		}
	}
	s.idx.Head = to
	c.saveIndex(s.idx)
}

func (s *session) retry(obj, format string, args ...any) {
	s.idx.Retry = append(s.idx.Retry, obj)
	s.warn(format+"; its object is kept and the sync tries again", args...)
}

// apply writes a note from the repository into the vault. If the vault
// file changed since it was last mirrored, the edit stays, goes out with
// the next mirror out, and the incoming version is saved beside it.
func (s *session) apply(p, obj string, content []byte) {
	disk := s.diskPath(p)
	full, cur, exists, err := s.local(disk, false)
	e, indexed := s.idx.Entries[p]
	switch {
	case err == nil && exists && sha(cur) == sha(content):
	case err == nil && exists && (!indexed || sha(cur) != e.Hash):
		s.conflictCopy(p, content)
		return
	case err == nil:
		if full, _, _, err = s.local(disk, true); err == nil {
			err = fsutil.AtomicWrite(full, content)
		}
		s.res.Changed = s.res.Changed || err == nil
	}
	if err != nil {
		s.retry(obj, "not written: %s (%v)", p, err)
	} else {
		s.idx.Entries[p] = entry{Hash: sha(content), Obj: obj}
	}
}

// remove deletes a note whose object is gone, unless it changed since it
// was last mirrored; then the edit wins and goes out again.
func (s *session) remove(p, obj string) {
	full, cur, exists, err := s.local(s.diskPath(p), false)
	if exists && sha(cur) == s.idx.Entries[p].Hash {
		err = os.Remove(full)
		exists = err != nil
		for dir := filepath.Dir(full); err == nil && dir != s.c.vault && os.Remove(dir) == nil; dir = filepath.Dir(dir) {
		}
		s.res.Changed = true
	}
	if err != nil {
		s.retry(obj, "not deleted: %s (%v)", p, err)
	} else if !exists {
		delete(s.idx.Entries, p)
	}
}

// local reads the vault file at disk. No component may be a symlink or a
// name this file system holds as another one; with create, missing folders
// are made, else a missing folder or file means the file does not exist.
func (s *session) local(disk string, create bool) (full string, cur []byte, exists bool, err error) {
	full, parts := s.c.vault, strings.Split(disk, "/")
	for i, part := range parts {
		full = filepath.Join(full, part)
		name, last := path.Join(parts[:i+1]...), i == len(parts)-1
		st, err := os.Lstat(full)
		switch {
		case errors.Is(err, fs.ErrNotExist) && create && !last:
			err = os.Mkdir(full, 0o777)
		case errors.Is(err, fs.ErrNotExist), err == nil && !create && !last && st.Mode().IsRegular():
			return full, nil, false, nil
		case err != nil:
		case st.Mode()&fs.ModeSymlink != 0 || !last && !st.IsDir():
			err = fmt.Errorf("%s is a symlink or a file", name)
		case !s.sameName(norm.NFC.String(name), name):
			err = fmt.Errorf("another file on this file system has the same name as %s", name)
		}
		if err != nil {
			return "", nil, false, err
		}
	}
	cur, err = vault.ReadRegularFile(full, maxFileBytes)
	return full, cur, err == nil, err
}

// sameName probes whether the existing file or folder at disk is p and not
// another name this file system holds as the same one.
func (s *session) sameName(p, disk string) bool {
	if f, ok := s.scan.files[p]; ok && f.disk == disk || s.scan.dirs[p] == disk {
		return true
	}
	names, _ := os.ReadDir(filepath.Join(s.c.vault, path.Dir(disk)))
	return slices.ContainsFunc(names, func(e os.DirEntry) bool { return norm.NFC.String(e.Name()) == path.Base(p) })
}
