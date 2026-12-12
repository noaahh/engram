package cryptsync

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"golang.org/x/text/unicode/norm"

	"github.com/noaahh/engram/internal/fsutil"
)

// ErrChanged means a vault file changed while engram was syncing it. The
// sync stops without touching it and the next sync starts over.
var ErrChanged = errors.New("a vault file changed while syncing; the sync will be retried")

func changedf(format string, args ...any) error {
	return fmt.Errorf("%w (%s)", ErrChanged, fmt.Sprintf(format, args...))
}

// applier writes a merge plan into the vault.
type applier struct {
	root          string
	stamp         string
	skipped       map[string]string
	skippedInodes []skippedInode
	hook          func(string) error
}

// unscannedOccupant reports whether a file the scan skipped holds the
// logical path rel, written at disk on this file system.
func (a *applier) unscannedOccupant(rel, disk string) (string, bool) {
	if reason, ok := a.skipped[rel]; ok {
		return reason, true
	}
	if reason, ok := a.skipped[fold(rel)]; ok {
		return reason, true
	}
	if len(a.skippedInodes) > 0 {
		if st, err := os.Lstat(a.abs(disk)); err == nil {
			for _, si := range a.skippedInodes {
				if si.info != nil && os.SameFile(st, si.info) {
					return si.reason, true
				}
			}
		}
	}
	return "", false
}

func (a *applier) abs(rel string) string { return filepath.Join(a.root, filepath.FromSlash(rel)) }

func trashRoot(root string) string { return filepath.Join(root, ".trash", "engram-sync") }

func (a *applier) trashDir() string { return filepath.Join(trashRoot(a.root), a.stamp) }

// asideRoot holds files moved out of the way during a step. Each sits at
// .aside/<unique>/<vault path as the file system spells it>, so a sync cut
// short can put it back under the same name.
func asideRoot(root string) string { return filepath.Join(trashRoot(root), ".aside") }

// checkTargetDisk refuses to write through a symlink or into something that
// is not a folder, so a path from the remote can never reach outside the
// vault, and refuses paths the vault may not hold on every machine: it
// validates the logical (NFC) path against CheckPath and checks every
// component of the on-disk path against symlinks and non-files.
func (a *applier) checkTargetDisk(logical, disk string) error {
	if err := CheckPath(logical); err != nil {
		return fmt.Errorf("cannot write %s here: %v", logical, err)
	}
	cur := a.root
	parts := strings.Split(disk, "/")
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		st, err := os.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if st.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("refusing to write %s: %s is a symlink", logical, strings.Join(parts[:i+1], "/"))
		}
		if i < len(parts)-1 && !st.IsDir() {
			return fmt.Errorf("cannot write %s: %s is a file", logical, strings.Join(parts[:i+1], "/"))
		}
		if i == len(parts)-1 && st.IsDir() && removeEmptyDirs(cur) == nil {
			// A folder left empty, for example after its notes moved or
			// were deleted, holds nothing and makes way for the file.
			return nil
		}
		if i == len(parts)-1 && !st.Mode().IsRegular() {
			return fmt.Errorf("cannot write %s: a folder or another non-file has that name", logical)
		}
	}
	return nil
}

// moveAside renames a vault file out of the way and checks that it still
// holds the bytes the scan saw. If it does not, a person saved it during the
// sync: it is put back and the sync stops.
func (a *applier) moveAside(rel, want string, dest string) error {
	src := a.abs(rel)
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return err
	}
	if err := os.Rename(src, dest); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return changedf("%s disappeared", rel)
		}
		return err
	}
	fsyncDir(filepath.Dir(src))
	got, _, _, err := hashFile(dest)
	if err != nil || got != want {
		if putBack(dest, src) == nil {
			cleanAside(a.root, dest)
		}
		return changedf("%s was edited", rel)
	}
	return nil
}

func (a *applier) newAside(rel string) string {
	return filepath.Join(asideRoot(a.root), newID()[:16], filepath.FromSlash(rel))
}

// trashPath is where a removed file goes when its bytes are kept.
func (a *applier) trashPath(rel string) string {
	p := filepath.Join(a.trashDir(), filepath.FromSlash(rel))
	if fsutil.Exists(p) {
		dir, name := filepath.Split(p)
		suffix := fsutil.Suffix(name)
		tag := "-" + newID()[:6] + suffix
		stem := truncateUTF8(fsutil.Stem(name), maxSegmentBytes-len(tag))
		p = filepath.Join(dir, stem+tag)
	}
	return p
}

// cleanAside removes the empty folders an aside file leaves behind.
func cleanAside(root, p string) {
	top := asideRoot(root)
	for dir := filepath.Dir(p); dir != top && strings.HasPrefix(dir, top); dir = filepath.Dir(dir) {
		if os.Remove(dir) != nil {
			return
		}
	}
}

func isUnsupportedFS(err error) bool {
	return errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.EOPNOTSUPP) ||
		errors.Is(err, syscall.EXDEV) || errors.Is(err, syscall.EMLINK) || errors.Is(err, syscall.ENOSYS) ||
		errors.Is(err, syscall.EINVAL)
}

// copyNoReplace copies from to to without overwriting an existing file (using
// O_CREATE|O_EXCL), flushes to disk, and verifies the copy's SHA-256 hash
// against the source bytes written. Used on file systems that support neither
// hard links nor exclusive renames (such as exFAT).
func copyNoReplace(from, to string) error {
	src, err := os.OpenFile(from, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer src.Close()
	st, err := src.Stat()
	if err != nil {
		return err
	}
	mode := st.Mode().Perm()
	if mode == 0 {
		mode = 0o666 &^ fsutil.Umask()
	}
	dst, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, mode)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(dst, h), src)
	if err == nil {
		err = fsyncFile(dst)
	}
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(to)
		return err
	}
	want := hex.EncodeToString(h.Sum(nil))
	got, _, _, err := hashFile(to)
	if err != nil || got != want {
		os.Remove(to)
		if err != nil {
			return fmt.Errorf("verifying copied %s: %w", to, err)
		}
		return fmt.Errorf("verifying copied %s: hash mismatch", to)
	}
	return nil
}

// hardLink and renameExcl are os.Link and renameNoReplace. Tests replace
// them to stand in for file systems that support neither.
var (
	hardLink   = os.Link
	renameExcl = renameNoReplace
)

// putInPlace makes the finished file at name appear at full without ever
// replacing a file that is already there: a hard link, or an exclusive rename,
// or a hash-verified exclusive copy on file systems that support neither.
func putInPlace(name, full string) error {
	err := hardLink(name, full)
	if err == nil {
		return nil
	}
	if errors.Is(err, fs.ErrExist) {
		return err
	}
	if !isUnsupportedFS(err) {
		return err
	}
	rerr := renameExcl(name, full)
	if rerr == nil {
		return nil
	}
	if errors.Is(rerr, fs.ErrExist) {
		return rerr
	}
	if !isUnsupportedFS(rerr) {
		return rerr
	}
	return copyNoReplace(name, full)
}

// putBack moves an aside file back to dst without ever overwriting a file
// that appeared at dst, then removes the source if it still exists.
func putBack(aside, dst string) error {
	if err := putInPlace(aside, dst); err != nil {
		return err
	}
	if err := os.Remove(aside); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	fsyncDir(filepath.Dir(dst))
	return nil
}

// install puts data at the logical path, written at disk: the spelling this
// file system already has for the file or its folder, which on a file system
// that keeps Unicode spellings apart may differ from the NFC logical path.
// When want is not empty, disk must still hold the bytes hashed as want; keep
// moves those bytes to the trash rather than deleting them. The new file
// appears without replacing anything, which fails if a file appeared
// meanwhile, so a save made by hand at any moment ends up either in place or
// in the trash, never overwritten.
func (a *applier) install(logical, disk string, data []byte, want string, keep bool) error {
	if disk == "" {
		disk = logical
	}
	if err := a.checkTargetDisk(logical, disk); err != nil {
		return err
	}
	full := a.abs(disk)
	parent := filepath.Dir(full)
	if err := os.MkdirAll(parent, 0o777); err != nil {
		return err
	}
	if !fsutil.IsRelativeTo(fsutil.Resolve(parent), fsutil.Resolve(a.root)) {
		return fmt.Errorf("refusing to write %s outside the vault", logical)
	}
	mode := 0o666 &^ fsutil.Umask()
	if st, err := os.Lstat(a.abs(disk)); err == nil {
		mode = st.Mode().Perm()
	}
	tmp, err := os.CreateTemp(parent, ".engram-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Chmod(mode)
	}
	if err == nil {
		err = fsyncFile(tmp)
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	aside := ""
	if want != "" {
		aside = a.newAside(disk)
		if err := a.moveAside(disk, want, aside); err != nil {
			return err
		}
	}
	if err := putInPlace(name, full); err != nil {
		if aside != "" {
			// Put the file that was there back.
			if putBack(aside, a.abs(disk)) == nil {
				cleanAside(a.root, aside)
			}
		}
		if errors.Is(err, fs.ErrExist) {
			return changedf("%s appeared", logical)
		}
		return err
	}
	fsyncDir(parent)
	if aside != "" {
		if keep {
			dest := a.trashPath(logical)
			if os.MkdirAll(filepath.Dir(dest), 0o700) == nil && os.Rename(aside, dest) == nil {
				fsyncDir(filepath.Dir(dest))
			}
		} else {
			os.Remove(aside)
		}
		cleanAside(a.root, aside)
	}
	return nil
}

// remove takes a vault file away, to the trash when keep is set.
func (a *applier) remove(rel, want string, keep bool) error {
	aside := a.newAside(rel)
	if err := a.moveAside(rel, want, aside); err != nil {
		if errors.Is(err, ErrChanged) && !fsutil.Exists(a.abs(rel)) && !fsutil.Exists(aside) {
			return nil // already gone
		}
		return err
	}
	if keep {
		dest := a.trashPath(norm.NFC.String(rel))
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			return err
		}
		if err := os.Rename(aside, dest); err != nil {
			return err
		}
		fsyncDir(filepath.Dir(dest))
	} else {
		os.Remove(aside)
	}
	cleanAside(a.root, aside)
	return nil
}

// recoverAsides puts back files a sync cut short had moved out of the way.
// A file whose place is free goes back; one whose place is taken again goes
// to the trash, unless it equals what is there. It runs before every sync,
// so a note moved aside by a crash is never published as deleted.
func recoverAsides(root, stamp string) []string {
	top := asideRoot(root)
	var warnings []string
	filepath.WalkDir(top, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(top, p)
		if err != nil {
			return nil
		}
		_, inner, ok := strings.Cut(filepath.ToSlash(rel), "/")
		if !ok {
			return nil
		}
		logical := norm.NFC.String(inner)
		if CheckPath(logical) != nil {
			return nil
		}
		a := &applier{root: root, stamp: stamp}
		full := a.abs(inner)
		if _, err := os.Lstat(full); errors.Is(err, fs.ErrNotExist) {
			if a.checkTargetDisk(logical, inner) == nil && os.MkdirAll(filepath.Dir(full), 0o777) == nil && putBack(p, full) == nil {
				warnings = append(warnings, fmt.Sprintf("put %s back where it was; an interrupted sync had moved it aside", logical))
				cleanAside(root, p)
			}
			return nil
		}
		got, _, _, err1 := hashFile(p)
		cur, _, _, err2 := hashFile(full)
		if err1 == nil && err2 == nil && got == cur {
			os.Remove(p)
		} else {
			dest := a.trashPath(logical)
			if os.MkdirAll(filepath.Dir(dest), 0o700) == nil && os.Rename(p, dest) == nil {
				warnings = append(warnings, fmt.Sprintf("an interrupted sync left another version of %s; it is in %s", logical, dest))
			}
		}
		cleanAside(root, p)
		return nil
	})
	return warnings
}

// failure is a target that could not be written in this vault.
type failure struct {
	t   target
	err error
}

// applied is what apply did: the paths it changed, the targets it could
// not write, and the scan paths it left in place because of them.
type applied struct {
	changed  []string
	failures []failure
	// kept are vault files apply left where they were although the plan
	// had them moved or removed.
	kept map[string]bool
}

// perFile reports whether err concerns one file only. Such a failure is
// reported and that file waits; anything else stops the sync.
func perFile(err error) bool {
	return err != nil && !errors.Is(err, ErrChanged)
}

// apply brings the vault to the plan's layout. The order makes a crash at
// any point safe: local bytes that move are first written to paths no file
// occupies, then remote bytes replace files whose bytes are either safe in
// the history (unchanged since the base) or were just copied, and files
// that are no longer wanted go last. Every destructive step checks that
// the file still holds the bytes the scan saw. Content that is neither in
// the history nor in the new layout goes to the trash instead of away.
//
// A target that cannot be written here (a name too long for this file
// system, a folder in the way, a symlink) is skipped and returned as a
// failure; whatever its bytes would have replaced stays. A hand edit during
// the sync stops it as a whole.
func (a *applier) apply(p plan, sc scan, remoteBytes func(id string) ([]byte, error), safe map[string]bool) (applied, error) {
	res := applied{kept: map[string]bool{}}
	targetAt := map[string]target{}
	for _, t := range p.targets {
		targetAt[t.path] = t
	}
	// present holds the bytes that are in place in the vault, so far. Bytes
	// sync overwrites go to the trash unless they are present or safe in the
	// encrypted history, files it removes unless they are present; pending
	// holds the bytes of targets not written yet, whose old copies must wait
	// for them.
	present := map[string]bool{}
	pending := map[string]bool{}
	keep := func(hash string) bool { return !present[hash] && !safe[hash] }
	scanPaths := sc.paths()
	// spell maps each folder the scan saw, in NFC, to its spelling on disk.
	spell := map[string]string{}
	for _, sp := range scanPaths {
		for d := path.Dir(sc[sp].disk); d != "."; d = path.Dir(d) {
			if k := norm.NFC.String(d); spell[k] == "" {
				spell[k] = d
			}
		}
	}
	// where is the spelling a target is written at: the file's own when the
	// vault holds it, else its path in the deepest folder the vault holds,
	// spelled as the vault spells it. On a file system that keeps Unicode
	// spellings apart, a note received in a folder named in NFD goes into
	// that folder instead of a second one spelled in NFC.
	where := func(logical string) string {
		if f, ok := sc[logical]; ok {
			return f.disk
		}
		for d := path.Dir(logical); d != "."; d = path.Dir(d) {
			if s, ok := spell[d]; ok {
				return s + strings.TrimPrefix(logical, d)
			}
		}
		return logical
	}
	// probeOccupant asks the actual file system which scanned file (if any)
	// occupies rel, matching by inode rather than by a folding table alone.
	probeOccupant := func(rel string) (string, bool) {
		if f, ok := sc[rel]; ok && f.info != nil {
			if st, err := os.Lstat(a.abs(f.disk)); err == nil && os.SameFile(st, f.info) {
				return rel, true
			}
		}
		st, err := os.Lstat(a.abs(where(rel)))
		if err != nil || !st.Mode().IsRegular() {
			return "", false
		}
		if f, ok := sc[rel]; ok && f.info != nil && os.SameFile(st, f.info) {
			return rel, true
		}
		for _, sp := range scanPaths {
			if f := sc[sp]; f.info != nil && os.SameFile(st, f.info) {
				return sp, true
			}
		}
		return "", false
	}

	// Read every local source first, so later steps cannot lose it.
	local := map[string][]byte{}
	for _, t := range p.targets {
		if t.src.local == "" {
			continue
		}
		if f, ok := sc[t.path]; ok && t.path == t.src.local && f.hash == t.hash {
			continue
		}
		if _, done := local[t.src.local]; done {
			continue
		}
		f := sc[t.src.local]
		data, err := readNoFollow(a.abs(f.disk))
		if err != nil || sha256Hex(data) != f.hash {
			return res, changedf("%s was edited", t.src.local)
		}
		local[t.src.local] = data
	}
	bytesOf := func(t target) ([]byte, error) {
		if t.src.local != "" {
			return local[t.src.local], nil
		}
		b, err := remoteBytes(t.src.remote)
		if err != nil {
			return nil, err
		}
		if sha256Hex(b) != t.hash {
			return nil, fmt.Errorf("object %s does not hold the bytes the merge expected", t.src.remote)
		}
		return b, nil
	}

	// A vault file whose bytes failed to reach their new place (including a
	// remote rename into an unwritable folder) is kept where it is, and
	// nothing may replace or remove it.
	pin := func(t target) {
		if t.src.local != "" {
			res.kept[t.src.local] = true
		}
		if t.prevLocal != "" {
			res.kept[t.prevLocal] = true
		}
	}
	var retry []target
	fail := func(t target, err error) {
		res.failures = append(res.failures, failure{t, err})
		pending[t.hash] = true
		pin(t)
	}
	done := func(t target) {
		present[t.hash] = true
		res.changed = append(res.changed, t.path)
	}

	handled := map[string]bool{} // scan paths already moved or replaced
	occOf := map[string]string{} // target path -> scan path sharing its inode on disk
	var fresh, moves, displaced, overwrites []target
	for _, t := range p.targets {
		occ, occupied := probeOccupant(t.path)
		if occupied {
			occOf[t.path] = occ
		}
		switch {
		case !occupied:
			fresh = append(fresh, t)
		case occ == t.path:
			if sc[occ].hash != t.hash {
				overwrites = append(overwrites, t)
			} else {
				present[t.hash] = true
			}
		case sc[occ].hash == t.hash && targetAt[occ].path == "":
			moves = append(moves, t)
		default:
			displaced = append(displaced, t)
		}
	}
	sort.SliceStable(fresh, func(i, j int) bool {
		return (fresh[i].src.local != "") && (fresh[j].src.local == "")
	})

	var writtenInodes []os.FileInfo
	isFSCollision := func(rel string) bool {
		st, err := os.Lstat(a.abs(where(rel)))
		if err != nil {
			return false
		}
		for _, wi := range writtenInodes {
			if os.SameFile(st, wi) {
				return true
			}
		}
		for _, sp := range scanPaths {
			if f := sc[sp]; f.info != nil && os.SameFile(st, f.info) {
				return true
			}
		}
		return false
	}

	// 1. Paths nothing occupies: copies of local bytes first, then remote files.
	for _, t := range fresh {
		data, err := bytesOf(t)
		if err != nil {
			return res, err
		}
		if err := a.install(t.path, where(t.path), data, "", false); err != nil {
			if errors.Is(err, ErrChanged) {
				if reason, ok := a.unscannedOccupant(t.path, where(t.path)); ok {
					fail(t, fmt.Errorf("local unscanned file occupies %s (%s)", t.path, reason))
					continue
				}
				if isFSCollision(t.path) {
					fail(t, fmt.Errorf("name %s collides with another file on this file system", t.path))
					continue
				}
			}
			if !perFile(err) {
				return res, err
			}
			retry = append(retry, t)
			pending[t.hash] = true
			pin(t)
			continue
		}
		if st, err := os.Lstat(a.abs(where(t.path))); err == nil {
			writtenInodes = append(writtenInodes, st)
		}
		done(t)
	}
	if err := a.hook("apply-after-copies"); err != nil {
		return res, err
	}
	// 2. A file whose name changes only in spelling that this file system
	// treats as the same inode (case-only, Cherokee, HFS+ ignorable runes):
	// verify the inode match and that the file is not pinned before renaming.
	for _, t := range moves {
		occ := occOf[t.path]
		if res.kept[occ] {
			fail(t, fmt.Errorf("%s holds bytes that could not be saved elsewhere first", occ))
			continue
		}
		err := a.checkTargetDisk(t.path, where(t.path))
		if err == nil {
			srcAbs := a.abs(sc[occ].disk)
			dstAbs := a.abs(where(t.path))
			got, _, srcSt, herr := hashFile(srcAbs)
			if herr != nil || got != sc[occ].hash {
				return res, changedf("%s was edited", occ)
			}
			dstSt, derr := os.Lstat(dstAbs)
			switch {
			case derr == nil && os.SameFile(srcSt, dstSt):
				err = os.Rename(srcAbs, dstAbs)
				if err == nil && !hasName(dstAbs) {
					// ext4 with casefold leaves the name as it was when the
					// old and the new name are one file.
					err = a.respell(sc[occ].disk, dstAbs)
				}
				if err == nil {
					fsyncDir(filepath.Dir(dstAbs))
				}
			case errors.Is(derr, fs.ErrNotExist):
				err = renameNoReplace(srcAbs, dstAbs)
				if err == nil {
					fsyncDir(filepath.Dir(dstAbs))
				}
			case derr == nil:
				return res, changedf("%s appeared", t.path)
			default:
				err = derr
			}
		}
		if err != nil {
			fail(t, err)
			res.kept[occ] = true
			continue
		}
		handled[occ] = true
		done(t)
	}
	// 3. Remote bytes over files that share an inode under another spelling, then in place.
	for _, t := range displaced {
		occ := occOf[t.path]
		if res.kept[occ] {
			fail(t, fmt.Errorf("%s holds bytes that could not be saved elsewhere first", occ))
			continue
		}
		if _, stays := targetAt[occ]; stays {
			// The file there is a target of its own: the two names are one
			// file on this file system, and the one already here stays.
			fail(t, fmt.Errorf("name %s collides with another file on this file system", t.path))
			continue
		}
		data, err := bytesOf(t)
		if err != nil {
			return res, err
		}
		if err := a.remove(sc[occ].disk, sc[occ].hash, keep(sc[occ].hash)); err != nil {
			if !perFile(err) {
				return res, err
			}
			fail(t, err)
			res.kept[occ] = true
			continue
		}
		handled[occ] = true
		if err := a.install(t.path, where(t.path), data, "", false); err != nil {
			if !perFile(err) {
				return res, err
			}
			fail(t, err)
			continue
		}
		done(t)
	}
	for _, t := range overwrites {
		f := sc[t.path]
		if res.kept[t.path] {
			fail(t, fmt.Errorf("%s holds bytes that could not be saved elsewhere first", t.path))
			continue
		}
		data, err := bytesOf(t)
		if err != nil {
			return res, err
		}
		if err := a.install(t.path, f.disk, data, f.hash, keep(f.hash)); err != nil {
			if !perFile(err) {
				return res, err
			}
			fail(t, err)
			res.kept[t.path] = true
			continue
		}
		done(t)
	}
	if err := a.hook("apply-after-writes"); err != nil {
		return res, err
	}
	// 4. Files that are no longer wanted. Bytes that survive elsewhere in the
	// vault are deleted; anything else, such as a note deleted on another
	// machine, goes to .trash/engram-sync/<time>/.
	var gone, later []string
	removeOld := func(sp string) error {
		f := sc[sp]
		// A file that goes away goes to the trash unless its bytes stay in
		// the vault, even when the history has them.
		if err := a.remove(f.disk, f.hash, !present[f.hash]); err != nil {
			if !perFile(err) {
				return err
			}
			res.kept[sp] = true
			res.failures = append(res.failures, failure{target{path: sp, hash: f.hash}, err})
			return nil
		}
		gone = append(gone, f.disk)
		res.changed = append(res.changed, sp)
		return nil
	}
	for _, sp := range scanPaths {
		if handled[sp] || res.kept[sp] {
			continue
		}
		if _, ok := targetAt[sp]; ok {
			continue
		}
		if h := sc[sp].hash; !present[h] && pending[h] {
			// Its bytes are to appear elsewhere but are not there yet.
			later = append(later, sp)
			continue
		}
		if err := removeOld(sp); err != nil {
			return res, err
		}
	}
	removeEmptyParents := func() {
		for _, g := range gone {
			dir := path.Dir(g)
			for dir != "." && dir != "/" {
				if os.Remove(a.abs(dir)) != nil {
					break
				}
				fsyncDir(filepath.Dir(a.abs(dir)))
				dir = path.Dir(dir)
			}
		}
		gone = nil
	}
	removeEmptyParents()
	// 5. New files a removal above made room for, such as a note whose
	// folder replaces a file of the same name, get a second chance. If the
	// file blocking a target's parent folder is the target's own old local
	// path (e.g. "Ideas" renamed to "Ideas/first.md"), move it aside so the
	// install can create the folder, putting it back if the install fails.
	failedFor := func(oldPath string) bool {
		for _, fl := range res.failures {
			if fl.t.src.local == oldPath || fl.t.prevLocal == oldPath {
				return true
			}
		}
		return false
	}
	selfBlocker := func(t target) string {
		for _, cand := range []string{t.src.local, t.prevLocal} {
			if cand == "" || handled[cand] || failedFor(cand) {
				continue
			}
			if _, wanted := targetAt[cand]; wanted {
				continue
			}
			f, ok := sc[cand]
			if !ok || f.info == nil {
				continue
			}
			parts := strings.Split(where(t.path), "/")
			for i := 1; i < len(parts); i++ {
				prefix := strings.Join(parts[:i], "/")
				if st, err := os.Lstat(a.abs(prefix)); err == nil && st.Mode().IsRegular() && os.SameFile(st, f.info) {
					return cand
				}
			}
		}
		return ""
	}
	for _, t := range retry {
		data, err := bytesOf(t)
		if err != nil {
			return res, err
		}
		err = a.install(t.path, where(t.path), data, "", false)
		var blocker, aside string
		if err != nil && perFile(err) {
			if b := selfBlocker(t); b != "" {
				f := sc[b]
				aside = a.newAside(f.disk)
				if merr := a.moveAside(f.disk, f.hash, aside); merr == nil {
					blocker = b
					err = a.install(t.path, where(t.path), data, "", false)
					if err != nil {
						if putBack(aside, a.abs(f.disk)) == nil {
							cleanAside(a.root, aside)
						}
						blocker, aside = "", ""
					}
				} else if !perFile(merr) {
					return res, merr
				}
			}
		}
		if err != nil {
			if errors.Is(err, ErrChanged) {
				if reason, ok := a.unscannedOccupant(t.path, where(t.path)); ok {
					fail(t, fmt.Errorf("local unscanned file occupies %s (%s)", t.path, reason))
					continue
				}
				if isFSCollision(t.path) {
					fail(t, fmt.Errorf("name %s collides with another file on this file system", t.path))
					continue
				}
			}
			if !perFile(err) {
				return res, err
			}
			fail(t, err)
			continue
		}
		if blocker != "" {
			f := sc[blocker]
			if keep(f.hash) {
				dest := a.trashPath(norm.NFC.String(f.disk))
				if os.MkdirAll(filepath.Dir(dest), 0o700) == nil && os.Rename(aside, dest) == nil {
					fsyncDir(filepath.Dir(dest))
				}
			} else {
				os.Remove(aside)
			}
			cleanAside(a.root, aside)
			handled[blocker] = true
			delete(res.kept, blocker)
		}
		for _, oldPath := range []string{t.src.local, t.prevLocal} {
			if oldPath == "" || oldPath == blocker {
				continue
			}
			delete(res.kept, oldPath)
			if _, wanted := targetAt[oldPath]; !wanted {
				if f, ok := sc[oldPath]; ok && fsutil.Exists(a.abs(f.disk)) {
					if err := a.remove(f.disk, f.hash, false); err != nil && !perFile(err) {
						return res, err
					}
				}
			}
		}
		done(t)
	}
	// 6. Old copies whose bytes waited for a target: removed if the target
	// is now in place, kept where they are otherwise.
	for _, sp := range later {
		if !present[sc[sp].hash] {
			res.kept[sp] = true
			res.failures = append(res.failures, failure{target{path: sp, hash: sc[sp].hash}, errors.New("its new place could not be written")})
			continue
		}
		if err := removeOld(sp); err != nil {
			return res, err
		}
	}
	removeEmptyParents()
	return res, nil
}

// hasName reports whether p's folder lists p's name spelled exactly so.
func hasName(p string) bool {
	names, err := os.ReadDir(filepath.Dir(p))
	if err != nil {
		return false
	}
	for _, e := range names {
		if e.Name() == filepath.Base(p) {
			return true
		}
	}
	return false
}

// respell gives the vault file at disk the spelling of dst, which this file
// system holds as the same file, through the aside folder: a sync cut short
// puts it back under its old name.
func (a *applier) respell(disk, dst string) error {
	aside := a.newAside(disk)
	if err := os.MkdirAll(filepath.Dir(aside), 0o700); err != nil {
		return err
	}
	if err := os.Rename(a.abs(disk), aside); err != nil {
		return err
	}
	fsyncDir(filepath.Dir(a.abs(disk)))
	if err := renameNoReplace(aside, dst); err != nil {
		if putBack(aside, a.abs(disk)) == nil {
			cleanAside(a.root, aside)
		}
		return err
	}
	cleanAside(a.root, aside)
	return nil
}

// readNoFollow reads a vault file without following a symlink at its name.
func readNoFollow(p string) ([]byte, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", p)
	}
	if st.Size() > maxFileBytes {
		return nil, fmt.Errorf("%s is larger than %d MB", p, maxFileBytes>>20)
	}
	buf, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(buf) > maxFileBytes {
		return nil, fmt.Errorf("%s grew past the size limit", p)
	}
	return buf, nil
}

// removeEmptyDirs removes dir if it holds nothing but empty folders, and
// leaves it alone otherwise.
func removeEmptyDirs(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Type()&fs.ModeSymlink != 0 || !e.IsDir() {
			return errors.New("not empty")
		}
		if err := removeEmptyDirs(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	if err := os.Remove(dir); err != nil {
		return err
	}
	fsyncDir(filepath.Dir(dir))
	return nil
}
