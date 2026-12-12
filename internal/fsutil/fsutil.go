// Package fsutil holds path routines that keep the containment checks exact:
// lexical splitting like a POSIX pure path, symlink resolution that works on
// paths that do not exist yet, and atomic writes.
package fsutil

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// ExpandUser replaces a leading "~" or "~/" with the home directory.
func ExpandUser(p string) string {
	if p != "~" && !strings.HasPrefix(p, "~/") {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return p
	}
	return home + p[1:]
}

// PathParts splits a slash-separated path into its components the way a
// POSIX pure path does: empty and "." components are dropped, ".." is kept,
// and an absolute path starts with "/".
func PathParts(p string) []string {
	var parts []string
	if strings.HasPrefix(p, "/") {
		parts = append(parts, "/")
	}
	for _, c := range strings.Split(p, "/") {
		if c == "" || c == "." {
			continue
		}
		parts = append(parts, c)
	}
	return parts
}

// IsAbs reports whether p is absolute in the POSIX sense.
func IsAbs(p string) bool { return strings.HasPrefix(p, "/") }

// Normalize joins the parts of p back into a string, so "Notes//a/./b.md"
// reads "Notes/a/b.md".
func Normalize(p string) string {
	parts := PathParts(p)
	if len(parts) == 0 {
		return "."
	}
	if parts[0] == "/" {
		return "/" + strings.Join(parts[1:], "/")
	}
	return strings.Join(parts, "/")
}

// Name is the final component of p.
func Name(p string) string {
	parts := PathParts(p)
	if len(parts) == 0 || parts[len(parts)-1] == "/" {
		return ""
	}
	return parts[len(parts)-1]
}

// Suffix is the extension of the final component, as pathlib on Python 3.14
// reports it (os.path.splitext): ".md" for "a.md", "" for ".md", "." for "a.".
func Suffix(p string) string {
	name := Name(p)
	body := strings.TrimLeft(name, ".")
	i := strings.LastIndexByte(body, '.')
	if i < 0 {
		return ""
	}
	return body[i:]
}

// Stem is the final component without its suffix.
func Stem(p string) string {
	name := Name(p)
	return strings.TrimSuffix(name, Suffix(name))
}

// IsRelativeTo reports whether p equals base or lies below it, by component.
func IsRelativeTo(p, base string) bool {
	if p == base {
		return true
	}
	if base == "/" {
		return strings.HasPrefix(p, "/")
	}
	return strings.HasPrefix(p, base+"/")
}

// Rel returns p relative to base, which must contain it.
func Rel(base, p string) string {
	if p == base {
		return "."
	}
	if base == "/" {
		return strings.TrimPrefix(p, "/")
	}
	return strings.TrimPrefix(p, base+"/")
}

// Resolve makes p absolute and resolves every symlink in the part of it that
// exists, keeping the rest as written. It matches os.path.realpath with
// strict=False, so it also works for files about to be created. Case is not
// canonicalised.
func Resolve(p string) string {
	if !filepath.IsAbs(p) {
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
	}
	pending := PathParts(p)[1:]
	resolved := "/"
	links := 0
	for len(pending) > 0 {
		comp := pending[0]
		pending = pending[1:]
		if comp == ".." {
			resolved = filepath.Dir(resolved)
			continue
		}
		next := filepath.Join(resolved, comp)
		st, err := os.Lstat(next)
		if err != nil || st.Mode()&fs.ModeSymlink == 0 {
			resolved = next
			continue
		}
		links++
		if links > 255 {
			// A symlink loop: keep the rest as written, as realpath does.
			resolved = filepath.Join(append([]string{next}, pending...)...)
			break
		}
		target, err := os.Readlink(next)
		if err != nil {
			resolved = next
			continue
		}
		if filepath.IsAbs(target) {
			resolved = "/"
		}
		pending = append(PathParts(target)[boolInt(filepath.IsAbs(target)):], pending...)
	}
	return resolved
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// IsSymlink reports whether p itself is a symlink.
func IsSymlink(p string) bool {
	st, err := os.Lstat(p)
	return err == nil && st.Mode()&fs.ModeSymlink != 0
}

// Exists reports whether p exists, following symlinks.
func Exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// IsFile reports whether p is a regular file, following symlinks.
func IsFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

// IsDir reports whether p is a directory, following symlinks.
func IsDir(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

// umask is read once at start-up, like the process umask a new file gets.
var umask = func() os.FileMode {
	m := syscall.Umask(0o022)
	syscall.Umask(m)
	return os.FileMode(m)
}()

// Umask returns the process umask read at start-up.
func Umask() os.FileMode { return umask }

// AtomicWrite writes data through a synced sibling temp file that is renamed
// into place. An existing file keeps its permission bits; a new one gets the
// usual umask-derived mode. Bytes are written as given, so line endings stay.
func AtomicWrite(path string, data []byte) error {
	mode := 0o666 &^ umask
	if st, err := os.Lstat(path); err == nil {
		mode = st.Mode().Perm()
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".engram-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	fail := func(err error) error {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Chmod(mode); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	if dir, err := os.Open(filepath.Dir(path)); err == nil {
		dir.Sync()
		dir.Close()
	}
	return nil
}
