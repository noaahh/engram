package artifact

import (
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/noaahh/engram/internal/fsutil"
	"github.com/noaahh/engram/internal/vault"
)

// Collect reads what to publish from path: an .html file, which becomes
// index.html, or a folder that holds an index.html. Everything read must lie
// inside roots.
func Collect(path string, roots []string, maxBytes int) ([]File, error) {
	if len(roots) == 0 {
		return nil, vault.Errorf("publishing from a path is disabled; set ENGRAM_ATTACH_ROOTS to allow folders, or pass html")
	}
	src := fsutil.ExpandUser(path)
	if !fsutil.IsAbs(src) {
		return nil, vault.Errorf("path must be absolute")
	}
	if fsutil.IsSymlink(src) {
		return nil, vault.Errorf("%s is a symlink; publish the real file or folder", fsutil.Name(src))
	}
	real, err := filepath.EvalSymlinks(src)
	if err != nil {
		return nil, vault.NotFoundf("nothing at %s", path)
	}
	inside := false
	for _, r := range roots {
		inside = inside || fsutil.IsRelativeTo(real, r)
	}
	if !inside {
		return nil, vault.Errorf("path is outside the folders allowed by ENGRAM_ATTACH_ROOTS")
	}

	var files []File
	total := 0
	// Both caps apply while reading, so a huge folder fails early.
	add := func(name, full string) error {
		if len(files) == maxFiles {
			return vault.Errorf("more than %d files", maxFiles)
		}
		data, err := vault.ReadRegularFileWithin(full, maxBytes-total, roots)
		if err != nil {
			if vault.IsPolicy(err) && strings.Contains(err.Error(), "KB cap") {
				return tooBig(maxBytes)
			}
			return err
		}
		total += len(data)
		files = append(files, File{Path: name, Data: data})
		return nil
	}

	if !fsutil.IsDir(real) {
		if ext := strings.ToLower(filepath.Ext(real)); ext != ".html" && ext != ".htm" {
			return nil, vault.Errorf("path must be an .html file or a folder with an %s", IndexName)
		}
		if err := add(IndexName, real); err != nil {
			return nil, err
		}
		return files, nil
	}
	if !fsutil.IsFile(filepath.Join(real, IndexName)) {
		return nil, vault.Errorf("the folder has no %s", IndexName)
	}
	err = filepath.WalkDir(real, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == real {
			return err
		}
		rel := filepath.ToSlash(fsutil.Rel(real, p))
		switch name := d.Name(); {
		case name == ".DS_Store":
			return nil
		// A project folder is a mistake, and its hidden files are where secrets live.
		case strings.HasPrefix(name, ".") || name == "node_modules":
			return vault.Errorf("%s does not belong in an artifact; publish a folder that holds only the page", rel)
		case d.Type()&fs.ModeSymlink != 0:
			return vault.Errorf("%s is a symlink; artifacts hold regular files only", rel)
		case d.IsDir():
			return nil
		}
		return add(rel, p)
	})
	if err != nil {
		return nil, err
	}
	return files, nil
}
