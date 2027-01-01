package artifact

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/text/unicode/norm"

	"github.com/noaahh/engram/internal/fsutil"
	"github.com/noaahh/engram/internal/textutil"
	"github.com/noaahh/engram/internal/vault"
)

const (
	maxFiles   = 1000
	maxText    = 8 << 20 // the secret scan needs about 50 times a text's size in memory
	maxSlug    = 80
	maxMeta    = 200 // runes in a title or source
	stagingTag = ".staging-"
)

var (
	slugRE    = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	nonSlugRE = regexp.MustCompile(`[^a-z0-9]+`)
)

// Store reads and writes artifacts under one directory. Its lock covers one
// process only, so exactly one server may own a directory.
type Store struct {
	dir      string
	maxBytes int
	mu       sync.Mutex // held while publishing
}

// Open returns a store over dir, creating it if needed. maxBytes caps one version's total size.
func Open(dir string, maxBytes int) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Store{dir: dir, maxBytes: maxBytes}, nil
}

func checkSlug(slug string) error {
	if len(slug) > maxSlug || !slugRE.MatchString(slug) {
		return vault.Errorf("%s is not an artifact slug", textutil.Repr(slug))
	}
	return nil
}

// NewSlug derives an unused slug from a title, such as "recs-dashboard-3f9a".
func (s *Store) NewSlug(title string) (string, error) {
	// Decomposing turns an accented letter into the letter and a mark, and
	// the mark is then dropped rather than becoming a hyphen.
	plain := strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Mn, r) {
			return -1
		}
		return unicode.ToLower(r)
	}, norm.NFKD.String(title))
	base := strings.Trim(nonSlugRE.ReplaceAllString(plain, "-"), "-")
	if len(base) > 60 {
		base = strings.Trim(base[:60], "-")
	}
	if base == "" {
		base = "artifact"
	}
	for range 20 {
		var b [2]byte
		rand.Read(b[:])
		slug := base + "-" + hex.EncodeToString(b[:])
		if !fsutil.Exists(filepath.Join(s.dir, slug)) {
			return slug, nil
		}
	}
	return "", fmt.Errorf("no free slug for %s", base)
}

// CheckMeta validates what a publish says about an artifact.
func CheckMeta(m Meta) error {
	if textutil.Strip(m.Title) == "" {
		return vault.Errorf("title is required")
	}
	for _, f := range []struct{ name, value string }{{"title", m.Title}, {"source", m.Source}} {
		if len([]rune(f.value)) > maxMeta {
			return vault.Errorf("%s is over %d characters", f.name, maxMeta)
		}
		if strings.ContainsFunc(f.value, func(r rune) bool {
			return unicode.IsControl(r) || r == '\u2028' || r == '\u2029'
		}) {
			return vault.Errorf("%s must be a single line", f.name)
		}
	}
	return nil
}

func checkPath(p string) error {
	if p == "" || strings.ContainsFunc(p, func(r rune) bool { return r == '\\' || unicode.IsControl(r) }) {
		return vault.Errorf("%s is not a usable file path", textutil.Repr(p))
	}
	for _, part := range strings.Split(p, "/") {
		// Covers "..", "." and hidden files alike.
		if part == "" || strings.HasPrefix(part, ".") {
			return vault.Errorf("%s: hidden files and relative segments are not published", textutil.Repr(p))
		}
	}
	return nil
}

// CheckFiles validates a version's files: paths, size, secrets and index.html.
// It reads every byte, which takes a while for large text.
func (s *Store) CheckFiles(files []File) error {
	if err := s.checkLayout(files); err != nil {
		return err
	}
	for _, f := range files {
		text, err := textutil.DecodeStrict(f.Data)
		if err != nil {
			continue // not text
		}
		if len(text) > maxText {
			return vault.Errorf("%s: a text file may have at most %dMB", f.Path, maxText>>20)
		}
		if err := vault.CheckSecrets(text, nil); err != nil {
			return vault.Errorf("%s: %v", f.Path, err)
		}
	}
	return nil
}

func (s *Store) checkLayout(files []File) error {
	if len(files) > maxFiles {
		return vault.Errorf("more than %d files", maxFiles)
	}
	total, index := 0, false
	// Folded, because macOS would store two spellings as one file.
	names, folders := map[string]bool{}, map[string]bool{}
	for _, f := range files {
		if err := checkPath(f.Path); err != nil {
			return err
		}
		key := vault.Fold(f.Path)
		if names[key] {
			return vault.Errorf("%s is there twice", f.Path)
		}
		names[key] = true
		for i, c := range key {
			if c == '/' {
				folders[key[:i]] = true
			}
		}
		index = index || f.Path == IndexName
		if total += len(f.Data); total > s.maxBytes {
			return tooBig(s.maxBytes)
		}
	}
	for name := range names {
		if folders[name] {
			return vault.Errorf("%s is both a file and a folder", name)
		}
	}
	if !index {
		return vault.Errorf("an artifact needs an %s", IndexName)
	}
	return nil
}

func tooBig(limit int) error {
	return vault.Errorf("artifact is over the %dKB cap", limit/1024)
}

// Publish writes the next version of an artifact. base is the live version it
// replaces, or 0 for a new artifact under a slug from NewSlug. Callers run
// CheckFiles first, outside any lock; only its secret scan is not repeated here.
func (s *Store) Publish(slug string, base int, meta Meta, files []File) (*Artifact, error) {
	if err := checkSlug(slug); err != nil {
		return nil, err
	}
	if err := CheckMeta(meta); err != nil {
		return nil, err
	}
	if err := s.checkLayout(files); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	dir := filepath.Join(s.dir, slug)
	if base == 0 {
		if fsutil.Exists(dir) || fsutil.IsSymlink(dir) {
			return nil, vault.Errorf("artifact %s already exists", slug)
		}
		// Built under a hidden name, which List skips, so that nobody sees an
		// artifact without its record, not even after a crash.
		staging, err := os.MkdirTemp(s.dir, stagingTag)
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(staging) // a no-op once renamed
		a := &Artifact{Slug: slug, Meta: meta}
		if err := publish(staging, a, files); err != nil {
			return nil, err
		}
		if err := os.Rename(staging, dir); err != nil {
			return nil, err
		}
		if d, err := os.Open(s.dir); err == nil {
			d.Sync()
			d.Close()
		}
		return a, nil
	}
	a, err := s.Get(slug)
	if err != nil {
		return nil, err
	}
	if err := CheckBase(a, base); err != nil {
		return nil, err
	}
	a.Meta = meta
	if err := publish(dir, a, files); err != nil {
		return nil, err
	}
	return a, nil
}

// CheckBase refuses a base version that is not the live one.
func CheckBase(a *Artifact, base int) error {
	if live := a.Live().N; base != live {
		return vault.Errorf("base_version %d is not the live version of %s, which is %d; "+
			"read it with artifact_get before publishing over it", base, a.Slug, live)
	}
	return nil
}

// publish writes the next version of a and then its record into dir. Only the record
// makes a version live, so a crash before that leaves the old one in place.
func publish(dir string, a *Artifact, files []File) error {
	staging, err := os.MkdirTemp(dir, stagingTag)
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging) // a no-op once renamed

	v := Version{N: len(a.Versions) + 1, Created: time.Now().UTC().Truncate(time.Second)}
	for _, f := range files {
		target := filepath.Join(staging, filepath.FromSlash(f.Path))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		if err := fsutil.AtomicWrite(target, f.Data); err != nil {
			return err
		}
		v.Bytes += int64(len(f.Data))
		v.Files = append(v.Files, f.Path)
	}
	sort.Strings(v.Files)

	final := filepath.Join(dir, strconv.Itoa(v.N))
	// The record does not list this number, so a folder there is what a crash
	// between the rename and the record left behind.
	if err := os.RemoveAll(final); err != nil {
		return err
	}
	if err := os.Rename(staging, final); err != nil {
		return err
	}
	a.Versions = append(a.Versions, v)
	data, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.AtomicWrite(filepath.Join(dir, RecordName), append(data, '\n'))
}

// Get returns one artifact's record.
func (s *Store) Get(slug string) (*Artifact, error) {
	if err := checkSlug(slug); err != nil {
		return nil, err
	}
	dir := filepath.Join(s.dir, slug)
	if !fsutil.Exists(dir) {
		return nil, vault.NotFoundf("no artifact %s", slug)
	}
	data, err := vault.ReadRegularFileWithin(filepath.Join(dir, RecordName), -1, []string{s.dir})
	if err != nil {
		return nil, fmt.Errorf("artifact %s has no readable record: %v", slug, err)
	}
	var a Artifact
	if err := json.Unmarshal(data, &a); err != nil {
		return nil, fmt.Errorf("artifact %s has a damaged record: %v", slug, err)
	}
	if a.Slug != slug || len(a.Versions) == 0 {
		return nil, fmt.Errorf("artifact %s has a damaged record", slug)
	}
	for i, v := range a.Versions {
		if v.N != i+1 {
			return nil, fmt.Errorf("artifact %s has a damaged record: version %d is out of order", slug, v.N)
		}
	}
	return &a, nil
}

// List returns every readable artifact, most recently published first, and a
// warning for each folder whose record cannot be read.
func (s *Store) List() ([]*Artifact, []string, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, nil, err
	}
	var list []*Artifact
	var warnings []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			continue
		}
		a, err := s.Get(e.Name())
		if err != nil {
			warnings = append(warnings, err.Error())
			continue
		}
		list = append(list, a)
	}
	slices.SortStableFunc(list, func(a, b *Artifact) int { return b.Live().Created.Compare(a.Live().Created) })
	return list, warnings, nil
}

// ReadFile returns one file of a version.
func (s *Store) ReadFile(slug string, n int, path string) ([]byte, error) {
	a, err := s.Get(slug)
	if err != nil {
		return nil, err
	}
	v, ok := a.Version(n)
	if !ok {
		return nil, vault.NotFoundf("%s has no version %d", slug, n)
	}
	if checkPath(path) != nil || !slices.Contains(v.Files, path) {
		return nil, vault.NotFoundf("%s version %d has no file %s", slug, n, textutil.Repr(path))
	}
	full := filepath.Join(s.dir, slug, strconv.Itoa(n), filepath.FromSlash(path))
	return vault.ReadRegularFileWithin(full, -1, []string{s.dir})
}

// Thumb returns the preview image of a version.
func (s *Store) Thumb(slug string, n int) ([]byte, error) {
	if checkSlug(slug) != nil || !s.HasThumb(slug, n) {
		return nil, vault.NotFoundf("no preview")
	}
	return vault.ReadRegularFileWithin(s.thumbPath(slug, n), -1, []string{s.dir})
}

// HasThumb reports whether a version has a preview image.
func (s *Store) HasThumb(slug string, n int) bool { return fsutil.IsFile(s.thumbPath(slug, n)) }

// SaveThumb stores the preview image of a version, next to its folder.
func (s *Store) SaveThumb(slug string, n int, image []byte) error {
	if err := checkSlug(slug); err != nil {
		return err
	}
	return fsutil.AtomicWrite(s.thumbPath(slug, n), image)
}

func (s *Store) thumbPath(slug string, n int) string {
	return filepath.Join(s.dir, slug, strconv.Itoa(n)+".webp")
}
