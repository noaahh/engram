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

	"golang.org/x/text/unicode/norm"

	"github.com/noaahh/engram/internal/vault"
)

// maxFileBytes is the largest vault file encrypted sync carries. Larger
// files stay local and are reported.
const maxFileBytes = 64 << 20

// scanFile is one regular file in the vault.
type scanFile struct {
	disk string // vault-relative path as the file system spells it
	hash string
	info os.FileInfo
}

// scan maps each file's logical path (NFC, slash-separated) to the file.
type scan map[string]scanFile

// scanResult holds the scanned regular files along with any files or folders
// the scan skipped (oversize, unreadable, symlinked, invalid path, or
// Unicode-normalization collision). Base entries matching a skipped file or
// folder are never published as deletions.
type scanResult struct {
	files         scan
	skipped       map[string]string // logical or folded path -> reason
	skippedDirs   map[string]string // logical or folded dir path -> reason
	skippedInodes []skippedInode
	warnings      []string
	// twins are files whose logical path another scanned file already has:
	// on a file system that keeps Unicode spellings apart, two names that
	// are equal in NFC. They are not synced under that path; a publish
	// renames them so both reach every machine.
	twins []scanTwin
}

// scanTwin is a file that has the same logical path as the file at other.
type scanTwin struct {
	disk, other, logical, hash string
}

func (tw scanTwin) warning() string {
	return fmt.Sprintf("not synced: %s has the same name as %s up to Unicode normalization", tw.disk, tw.other)
}

type skippedInode struct {
	info   os.FileInfo
	reason string
}

func (sr *scanResult) markSkipped(logical, reason string) {
	if sr.skipped == nil {
		sr.skipped = map[string]string{}
	}
	sr.skipped[logical] = reason
	sr.skipped[fold(logical)] = reason
}

func (sr *scanResult) markSkippedAt(full, logical, reason string) {
	sr.markSkipped(logical, reason)
	if st, err := os.Lstat(full); err == nil {
		sr.skippedInodes = append(sr.skippedInodes, skippedInode{info: st, reason: reason})
	}
}

func (sr *scanResult) markSkippedDir(logical, reason string) {
	if sr.skippedDirs == nil {
		sr.skippedDirs = map[string]string{}
	}
	sr.skippedDirs[logical] = reason
	sr.skippedDirs[fold(logical)] = reason
}

// scanVault lists every regular file in the vault whose path has no
// segment starting with a dot. That leaves out .git, .obsidian, .trash,
// temporary files and the encrypted repository. Symbolic links are never
// followed; unreadable files and folders, symlinks, oversize files and
// invalid paths are recorded in the result so base entries at those paths
// are kept unchanged rather than treated as deletions.
func scanVault(root string) (scanResult, error) {
	res := scanResult{
		files:       scan{},
		skipped:     map[string]string{},
		skippedDirs: map[string]string{},
	}
	var walk func(rel string) error
	walk = func(rel string) error {
		entries, err := os.ReadDir(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			if rel == "" {
				return err
			}
			logicalDir := norm.NFC.String(rel)
			reason := fmt.Sprintf("folder cannot be read: %v", err)
			res.markSkippedDir(logicalDir, reason)
			res.warnings = append(res.warnings, fmt.Sprintf("not synced: folder %s (%v)", rel, err))
			return nil
		}
		for _, e := range entries {
			name := e.Name()
			if strings.HasPrefix(name, ".") {
				continue
			}
			child := name
			if rel != "" {
				child = rel + "/" + name
			}
			logical := norm.NFC.String(child)
			switch {
			case e.Type()&os.ModeSymlink != 0:
				res.markSkipped(logical, "replaced by a symlink")
				res.markSkippedDir(logical, "folder is a symlink")
				continue
			case e.IsDir():
				if err := walk(child); err != nil {
					return err
				}
				continue
			case !e.Type().IsRegular():
				res.markSkipped(logical, "not a regular file")
				continue
			}
			fullPath := filepath.Join(root, filepath.FromSlash(child))
			if err := CheckPath(logical); err != nil {
				res.markSkippedAt(fullPath, logical, err.Error())
				res.warnings = append(res.warnings, fmt.Sprintf("not synced: %s (%v)", child, err))
				continue
			}
			hash, size, info, err := hashFile(fullPath)
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					continue
				}
				res.markSkippedAt(fullPath, logical, err.Error())
				res.warnings = append(res.warnings, fmt.Sprintf("not synced: %s (%v)", child, err))
				continue
			}
			if size > maxFileBytes {
				reason := fmt.Sprintf("larger than %d MB", maxFileBytes>>20)
				res.markSkippedAt(fullPath, logical, reason)
				res.warnings = append(res.warnings, fmt.Sprintf("not synced: %s is %s", child, reason))
				continue
			}
			f := scanFile{disk: child, hash: hash, info: info}
			if prev, ok := res.files[logical]; ok {
				// Two names equal in NFC, which only a file system that keeps
				// Unicode spellings apart holds. The one spelled in NFC keeps
				// the path, or else the first by name; the other waits for a
				// publish to rename it.
				if child == logical {
					res.files[logical] = f
					f, prev = prev, f
				}
				tw := scanTwin{disk: f.disk, other: prev.disk, logical: logical, hash: f.hash}
				res.markSkippedAt(filepath.Join(root, filepath.FromSlash(f.disk)), logical, "same name as "+prev.disk+" up to Unicode normalization")
				res.twins = append(res.twins, tw)
				continue
			}
			res.files[logical] = f
		}
		return nil
	}
	if err := walk(""); err != nil {
		return scanResult{}, err
	}
	return res, nil
}

// isVerifiablyAbsent reports whether rel is genuinely absent from the vault
// with its deepest existing parent folder readable and not a symlink. Only a
// verifiably absent file may be treated as a local deletion.
func isVerifiablyAbsent(root, rel string, sr scanResult) (bool, string) {
	if reason, ok := sr.skipped[rel]; ok {
		return false, reason
	}
	if reason, ok := sr.skipped[fold(rel)]; ok {
		return false, reason
	}
	parts := strings.Split(rel, "/")
	for i := 1; i < len(parts); i++ {
		dir := strings.Join(parts[:i], "/")
		if reason, ok := sr.skippedDirs[dir]; ok {
			return false, reason
		}
		if reason, ok := sr.skippedDirs[fold(dir)]; ok {
			return false, reason
		}
	}
	cur := root
	deepestDir := root
	reachedParent := true
	for i := 0; i < len(parts)-1; i++ {
		cur = filepath.Join(cur, parts[i])
		st, err := os.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			reachedParent = false
			break
		}
		if err != nil {
			return false, err.Error()
		}
		if st.Mode()&fs.ModeSymlink != 0 {
			return false, "parent folder is a symlink"
		}
		if !st.IsDir() {
			// Parent folder was replaced by a regular file or non-dir.
			reachedParent = false
			break
		}
		deepestDir = cur
	}
	if err := checkDirReadable(deepestDir); err != nil {
		return false, fmt.Sprintf("parent folder is not readable: %v", err)
	}
	if !reachedParent {
		return true, ""
	}
	full := filepath.Join(root, filepath.FromSlash(rel))
	st, err := os.Lstat(full)
	if errors.Is(err, fs.ErrNotExist) {
		return true, ""
	}
	if err != nil {
		return false, err.Error()
	}
	if st.Mode()&fs.ModeSymlink != 0 {
		return false, "replaced by a symlink"
	}
	if st.IsDir() {
		// A folder holds the name: the file is gone from this vault, as when
		// a parent folder was replaced by a file above. If its bytes moved
		// to a new name (engram's file-versus-folder rename does that), the
		// scan pairs them with this object again.
		return true, ""
	}
	return false, "file exists on disk but was skipped by scan"
}

func checkDirReadable(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Readdirnames(1)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func hashFile(p string) (string, int64, os.FileInfo, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", 0, nil, err
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return "", 0, nil, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, info, nil
}

func (s scan) paths() []string {
	out := make([]string, 0, len(s))
	for p := range s {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// fold is the key under which two paths name the same file on a case- and
// normalization-insensitive file system such as macOS's.
func fold(p string) string { return vault.Fold(p) }

// sameDirFold reports whether a and b differ only in the case of folder
// names, with the file name itself spelled identically.
func sameDirFold(a, b string) bool {
	return path.Base(a) == path.Base(b) && fold(a) == fold(b)
}

// caseInsensitive probes whether the file system holding dir treats names
// that differ only in case as the same file.
func caseInsensitive(dir string) bool {
	f, err := os.CreateTemp(dir, ".engram-case-probe-")
	if err != nil {
		return false
	}
	name := f.Name()
	f.Close()
	defer os.Remove(name)
	base := filepath.Base(name)
	upper := filepath.Join(filepath.Dir(name), strings.ToUpper(base))
	if upper == name {
		return false
	}
	_, err = os.Lstat(upper)
	return err == nil
}
