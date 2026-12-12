// Package vault confines file access to one markdown vault and holds the
// markdown, frontmatter, link and secret rules the tools apply.
package vault

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/noaahh/engram/internal/config"
	"github.com/noaahh/engram/internal/fsutil"
	"github.com/noaahh/engram/internal/textutil"
)

// Kind tells a refused request (Value) from a missing note (NotFound).
type Kind int

const (
	// Value is a request the rules refuse.
	Value Kind = iota
	// NotFound is a note or file that does not exist.
	NotFound
)

// Error is a refusal or a miss with a message meant for the agent.
type Error struct {
	Kind Kind
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

// Errorf returns a Value error.
func Errorf(format string, args ...any) error {
	return &Error{Kind: Value, Msg: fmt.Sprintf(format, args...)}
}

// NotFoundf returns a NotFound error.
func NotFoundf(format string, args ...any) error {
	return &Error{Kind: NotFound, Msg: fmt.Sprintf(format, args...)}
}

// IsPolicy reports whether err is a Value or NotFound error from this package.
func IsPolicy(err error) bool {
	var e *Error
	return errors.As(err, &e)
}

// Vault holds operations confined to a single markdown vault directory.
type Vault struct {
	Config *config.Config
	Root   string
}

// New returns a Vault for the configured (already normalised) vault path.
func New(cfg *config.Config) *Vault {
	return &Vault{Config: cfg, Root: cfg.Vault}
}

// Join returns the absolute path of a vault-relative path, or the path itself
// when it is absolute, like joining two pure paths.
func (v *Vault) Join(rel string) string {
	if fsutil.IsAbs(rel) {
		return fsutil.Normalize(rel)
	}
	n := fsutil.Normalize(rel)
	if n == "." {
		return v.Root
	}
	return v.Root + "/" + n
}

// Rel returns path relative to the vault root.
func (v *Vault) Rel(path string) string { return fsutil.Rel(v.Root, path) }

// NoteProblem says why a vault-relative path is not a note tools may touch,
// or returns "" when it is one.
//
// Notes are .md files outside the skipped folders. Dot-folders (.git,
// .obsidian, ...) and hidden files are always refused, whatever
// ENGRAM_SKIP_DIRS says.
func (v *Vault) NoteProblem(rel string) string {
	parts := fsutil.PathParts(rel)
	if len(parts) == 0 || parts[0] == "/" || contains(parts, "..") {
		return "path must be vault-relative"
	}
	if Fold(fsutil.Suffix(rel)) != ".md" {
		return "only .md notes"
	}
	skip := v.foldedSkips()
	for _, part := range parts[:len(parts)-1] {
		if strings.HasPrefix(part, ".") || skip[Fold(part)] {
			return part + " is not a notes folder"
		}
	}
	if name := parts[len(parts)-1]; strings.HasPrefix(name, ".") {
		return name + " is a hidden file, not a note"
	}
	return ""
}

func (v *Vault) foldedSkips() map[string]bool {
	skip := make(map[string]bool, len(v.Config.SkipDirs))
	for _, d := range v.Config.SkipDirs {
		skip[Fold(d)] = true
	}
	return skip
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// CheckNote returns the NoteProblem as an error.
func (v *Vault) CheckNote(rel string) error {
	if p := v.NoteProblem(rel); p != "" {
		return Errorf("%s", p)
	}
	return nil
}

// IsRulesFile reports whether rel names the vault's rules file.
func (v *Vault) IsRulesFile(rel string) bool {
	return Fold(fsutil.Normalize(rel)) == Fold(fsutil.Normalize(v.Config.SchemaFile))
}

// CheckWritable refuses paths tools may not write: non-notes and the rules file.
func (v *Vault) CheckWritable(rel string) error {
	if err := v.CheckNote(rel); err != nil {
		return err
	}
	if v.IsRulesFile(rel) {
		return Errorf("%s is the vault's rules file; it is edited by people, not tools", v.Config.SchemaFile)
	}
	return nil
}

// InFolder reports whether rel lies inside the top-level folder.
func (v *Vault) InFolder(rel, folder string) bool {
	parts := fsutil.PathParts(rel)
	return len(parts) > 1 && Fold(parts[0]) == Fold(folder)
}

// IterNotes returns the absolute paths of every note tools may touch, sorted.
// Symlinked notes and the contents of symlinked folders are left out.
func (v *Vault) IterNotes() []string {
	var notes []string
	skip := v.foldedSkips()
	filepath.WalkDir(v.Root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() && path != v.Root {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if path != v.Root && (strings.HasPrefix(d.Name(), ".") || skip[Fold(d.Name())]) {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".md") || !d.Type().IsRegular() {
			return nil
		}
		if v.NoteProblem(v.Rel(path)) == "" {
			notes = append(notes, path)
		}
		return nil
	})
	return notes
}

// Contained resolves a path and requires it inside the vault, refusing symlinks.
func (v *Vault) Contained(path string) (string, error) {
	if fsutil.IsSymlink(path) {
		return "", Errorf("%s is a symlink; vault files must be regular files", fsutil.Name(path))
	}
	// Also refuse any symlinked parent component inside the vault.
	rootResolved := fsutil.Resolve(v.Root)
	cur := filepath.Dir(path)
	for cur != v.Root && cur != filepath.Dir(cur) {
		if fsutil.IsSymlink(cur) {
			return "", Errorf("%s is a symlink; vault directories must not be symlinks", fsutil.Name(cur))
		}
		if fsutil.Resolve(cur) == rootResolved {
			break
		}
		cur = filepath.Dir(cur)
	}
	resolved := fsutil.Resolve(path)
	if !fsutil.IsRelativeTo(resolved, rootResolved) {
		return "", Errorf("path escapes the vault")
	}
	return resolved, nil
}

// ReadNote reads a note's bytes after the same containment and policy checks as Resolve.
func (v *Vault) ReadNote(path string) ([]byte, error) {
	checked, err := v.Contained(path)
	if err != nil {
		return nil, err
	}
	if err := v.CheckNote(fsutil.Rel(fsutil.Resolve(v.Root), checked)); err != nil {
		return nil, err
	}
	return ReadRegularFile(checked, -1)
}

// NoteText is best-effort note text for scans; unreadable or unsafe paths read as empty.
func (v *Vault) NoteText(path string) string {
	data, err := v.ReadNote(path)
	if err != nil {
		return ""
	}
	return textutil.DecodeReplace(data)
}

// Resolve finds a note from a vault-relative path, a qmd path, or a bare title.
func (v *Vault) Resolve(note string) (string, error) {
	note = textutil.Strip(note)
	collection := v.Config.QmdCollection
	if strings.HasPrefix(note, "qmd://") {
		// qmd CLI may append query parameters such as ?index=<name>.
		note, _, _ = strings.Cut(note, "?")
		note = strings.TrimPrefix(note, "qmd://"+collection+"/")
	} else if strings.HasPrefix(note, collection+"/") {
		// qmd HTTP returns collection-prefixed paths without the qmd:// scheme.
		candidate := strings.TrimPrefix(note, collection+"/")
		if !fsutil.Exists(v.Join(note)) {
			note = candidate
		}
	}
	if note == "" {
		return "", Errorf("pass a vault-relative path or a note title")
	}
	if fsutil.IsAbs(note) {
		return "", Errorf("pass a vault-relative path or a title, not an absolute path")
	}
	if contains(fsutil.PathParts(note), "..") {
		return "", Errorf("path escapes the vault")
	}
	name := note
	if Fold(fsutil.Suffix(note)) != ".md" {
		name = note + ".md"
	}
	rel := fsutil.Normalize(name)
	direct := v.Join(rel)
	if fsutil.Exists(direct) || fsutil.IsSymlink(direct) {
		if err := v.CheckNote(rel); err != nil {
			return "", err
		}
		checked, err := v.Contained(direct)
		if err != nil {
			return "", err
		}
		// On case-insensitive filesystems, return the canonical on-disk casing.
		if want, err := os.Stat(checked); err == nil {
			for _, path := range v.IterNotes() {
				if st, err := os.Stat(path); err == nil && os.SameFile(st, want) {
					return path, nil
				}
			}
		}
		return "", Errorf("%s is not a readable note", rel)
	}
	wanted := QmdNorm(name)
	stem := strings.ToLower(fsutil.Stem(rel))
	for _, path := range v.IterNotes() {
		if QmdNorm(v.Rel(path)) == wanted || strings.ToLower(fsutil.Stem(path)) == stem {
			return v.Contained(path)
		}
	}
	return "", NotFoundf("no note in the vault matches %s", textutil.Repr(note))
}

// AttachmentFiles lists the regular files in the attachments folder, sorted.
func (v *Vault) AttachmentFiles() []string {
	dir := v.Join(v.Config.AttachmentsDir)
	if !fsutil.IsDir(dir) {
		return nil
	}
	var files []string
	// The trailing slash makes the walk follow a symlinked attachments folder.
	filepath.WalkDir(dir+"/", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if strings.HasPrefix(d.Name(), ".") || !fsutil.IsFile(path) {
			return nil
		}
		files = append(files, filepath.Clean(path))
		return nil
	})
	sort.Strings(files)
	return files
}

// Graph holds outgoing wikilinks per note and backlinks per lowercase target.
type Graph struct {
	Out  map[string][]string
	Back map[string]map[string]bool
}

// BuildGraph reads every note and records its links.
func (v *Vault) BuildGraph() Graph {
	g := Graph{Out: map[string][]string{}, Back: map[string]map[string]bool{}}
	for _, path := range v.IterNotes() {
		links := Outlinks(v.NoteText(path))
		g.Out[path] = links
		for _, target := range links {
			key := strings.ToLower(target)
			if g.Back[key] == nil {
				g.Back[key] = map[string]bool{}
			}
			g.Back[key][path] = true
		}
	}
	return g
}

// SimilarNotes returns existing note titles whose stem or alias is close to a
// new note's title.
func (v *Vault) SimilarNotes(rel string) []string {
	notesDir := v.Config.NotesDir
	if !v.InFolder(rel, notesDir) || fsutil.Exists(v.Join(rel)) {
		return nil
	}
	notesRoot := v.Join(notesDir)
	if !fsutil.IsDir(notesRoot) {
		return nil
	}
	entries, err := os.ReadDir(notesRoot)
	if err != nil {
		return nil
	}
	var keys []string
	names := map[string]string{}
	add := func(name, stem string) {
		key := folder.String(name)
		if _, ok := names[key]; !ok {
			keys = append(keys, key)
		}
		names[key] = stem
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".md") || e.Type()&fs.ModeSymlink != 0 {
			continue
		}
		path := filepath.Join(notesRoot, e.Name())
		meta, _ := Frontmatter(v.NoteText(path))
		stem := fsutil.Stem(path)
		add(stem, stem)
		if aliases, ok := meta.Get("aliases"); ok {
			for _, a := range Strings(aliases) {
				add(a, stem)
			}
		}
	}
	var out []string
	seen := map[string]bool{}
	for _, h := range closeMatches(folder.String(fsutil.Stem(rel)), keys, 5, 0.8) {
		if t := names[h]; !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

// openRegularFile opens a regular file without following a symlink at its
// final component.
func openRegularFile(path string) (*os.File, error) {
	name := fsutil.Name(path)
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if fsutil.IsSymlink(path) {
			return nil, Errorf("%s is a symlink; vault files must be regular files", name)
		}
		msg := err.Error()
		var errno syscall.Errno
		if errors.As(err, &errno) {
			msg = textutil.CapitalizeFirst(errno.Error())
		}
		return nil, NotFoundf("cannot open %s: %s", name, msg)
	}
	f := os.NewFile(uintptr(fd), path)
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !st.Mode().IsRegular() {
		f.Close()
		return nil, Errorf("%s is not a regular file", name)
	}
	return f, nil
}

// ReadRegularFile reads a regular file without following a symlink at its
// final component. With limit >= 0, reading stops one byte past it and a
// larger file is refused, so the cap holds for the bytes actually read, not
// a size reported earlier.
func ReadRegularFile(path string, limit int) ([]byte, error) {
	f, err := openRegularFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readLimited(f, limit)
}

// ReadRegularFileWithin is ReadRegularFile for a file that must lie inside
// one of roots. The check is made on the file actually opened, so swapping a
// folder on the path for a symlink between an earlier check and the open
// cannot lead outside the roots.
func ReadRegularFileWithin(path string, limit int, roots []string) ([]byte, error) {
	f, err := openRegularFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := fsutil.OpenedPath(f)
	if err != nil {
		return nil, err
	}
	if !insideAny(opened, roots) {
		return nil, Errorf("%s is outside the allowed folders", fsutil.Name(path))
	}
	return readLimited(f, limit)
}

// insideAny reports whether path lies in one of roots, each named the way
// the kernel names it once opened (its real path, in its on-disk case).
func insideAny(path string, roots []string) bool {
	for _, root := range roots {
		dir, err := os.Open(root)
		if err != nil {
			continue
		}
		real, err := fsutil.OpenedPath(dir)
		dir.Close()
		if err == nil && fsutil.IsRelativeTo(path, real) {
			return true
		}
	}
	return false
}

func readLimited(f *os.File, limit int) ([]byte, error) {
	if limit < 0 {
		return io.ReadAll(f)
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, Errorf("file is over the %dKB cap", limit/1024)
	}
	return data, nil
}
