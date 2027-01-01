package artifact

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/noaahh/engram/internal/fsutil"
)

func page(text string) []File { return []File{{Path: IndexName, Data: []byte(text)}} }

func newStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "store"), 4096)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func wantErr(t *testing.T, err error, substr string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), substr) {
		t.Fatalf("expected an error containing %q, got %v", substr, err)
	}
}

func create(t *testing.T, s *Store, title, text string) *Artifact {
	t.Helper()
	slug, err := s.NewSlug(title)
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.Publish(slug, 0, Meta{Title: title}, page(text))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestVersionsAreKept(t *testing.T) {
	s := newStore(t)
	a := create(t, s, "Zürich: Übersicht!", "one")
	if !strings.HasPrefix(a.Slug, "zurich-ubersicht-") {
		t.Fatalf("slug %q", a.Slug)
	}
	if _, err := s.Publish(a.Slug, 1, Meta{Title: "New"}, append(page("two"), File{"css/a.css", []byte("x")})); err != nil {
		t.Fatal(err)
	}
	_, err := s.Publish(a.Slug, 1, Meta{Title: "Stale"}, page("three"))
	wantErr(t, err, "which is 2")
	got, err := s.Get(a.Slug)
	if err != nil || got.Title != "New" || got.Live().N != 2 || got.Live().Bytes != 4 {
		t.Fatalf("%+v %v", got, err)
	}
	for n, want := range map[int]string{1: "one", 2: "two"} {
		if data, err := s.ReadFile(a.Slug, n, IndexName); err != nil || string(data) != want {
			t.Fatalf("version %d: %q %v", n, data, err)
		}
	}
	_, err = s.ReadFile(a.Slug, 1, "css/a.css")
	wantErr(t, err, "no file")
}

func TestFileAndMetaGuards(t *testing.T) {
	s := newStore(t)
	for name, c := range map[string]struct {
		files []File
		want  string
	}{
		"no index":    {[]File{{"a.html", nil}}, "needs an index.html"},
		"parent":      {append(page(""), File{"../x", nil}), "relative segments"},
		"absolute":    {append(page(""), File{"/etc/x", nil}), "relative segments"},
		"hidden":      {append(page(""), File{"a/.env", nil}), "hidden"},
		"backslash":   {append(page(""), File{`a\b`, nil}), "not a usable"},
		"case":        {append(page(""), File{"INDEX.html", nil}), "twice"},
		"file/folder": {append(page(""), File{"a", nil}, File{"A/b", nil}), "both a file and a folder"},
		"size":        {page(strings.Repeat("x", 5000)), "over the 4KB cap"},
		"secret":      {page("AKIA" + "IOSFODNN7EXAMPLE"), "index.html: content matches secret"},
	} {
		t.Run(name, func(t *testing.T) {
			err := s.CheckFiles(c.files)
			wantErr(t, err, c.want)
			if name != "secret" {
				_, err = s.Publish("x-1", 0, Meta{Title: "X"}, c.files)
				wantErr(t, err, c.want)
			}
		})
	}
	for _, slug := range []string{"", "..", "a/b", "A", "-a", strings.Repeat("a", 81)} {
		_, err := s.Publish(slug, 0, Meta{Title: "X"}, page(""))
		wantErr(t, err, "not an artifact slug")
		_, err = s.Get(slug)
		wantErr(t, err, "not an artifact slug")
	}
	_, err := s.Publish("x-1", 0, Meta{}, page(""))
	wantErr(t, err, "title is required")
	_, err = s.Publish("x-1", 0, Meta{Title: "a\nb"}, page(""))
	wantErr(t, err, "single line")
	if list, warnings, err := s.List(); len(list)+len(warnings) != 0 || err != nil {
		t.Fatalf("refused publishes left something: %v %v %v", list, warnings, err)
	}
}

func TestCrashLeftoversDoNotBlockPublishing(t *testing.T) {
	s := newStore(t)
	a := create(t, s, "Page", "one")
	orphan := filepath.Join(s.dir, a.Slug, "2")
	os.MkdirAll(orphan, 0o755)
	os.WriteFile(filepath.Join(orphan, "junk"), nil, 0o644)
	if _, err := s.Publish(a.Slug, 1, a.Meta, page("two")); err != nil {
		t.Fatal(err)
	}
	if fsutil.Exists(filepath.Join(orphan, "junk")) {
		t.Fatal("the leftover was mixed into the new version")
	}
	entries, _ := os.ReadDir(filepath.Join(s.dir, a.Slug))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), stagingTag) {
			t.Fatalf("staging folder left: %s", e.Name())
		}
	}
}

func TestDamagedRecordsAreReported(t *testing.T) {
	s := newStore(t)
	create(t, s, "Good", "x")
	for slug, record := range map[string]string{
		"bad-json": "{", "bad-slug": `{"slug":"other","versions":[{"n":1}]}`,
		"bad-none": `{"slug":"bad-none","versions":[]}`, "bad-order": `{"slug":"bad-order","versions":[{"n":2}]}`,
	} {
		os.MkdirAll(filepath.Join(s.dir, slug), 0o755)
		os.WriteFile(filepath.Join(s.dir, slug, RecordName), []byte(record), 0o644)
	}
	list, warnings, err := s.List()
	if err != nil || len(list) != 1 || len(warnings) != 4 {
		t.Fatalf("%v %v %v", list, warnings, err)
	}
}

func TestSymlinkInStoreIsNotFollowed(t *testing.T) {
	s := newStore(t)
	a := create(t, s, "Page", "one")
	secret := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(secret, []byte("outside"), 0o644)
	index := filepath.Join(s.dir, a.Slug, "1", IndexName)
	os.Remove(index)
	os.Symlink(secret, index)
	_, err := s.ReadFile(a.Slug, 1, IndexName)
	wantErr(t, err, "symlink")
	version := filepath.Join(s.dir, a.Slug, "1")
	os.RemoveAll(version)
	os.Rename(secret, filepath.Join(filepath.Dir(secret), IndexName))
	os.Symlink(filepath.Dir(secret), version)
	if data, err := s.ReadFile(a.Slug, 1, IndexName); err == nil {
		t.Fatalf("read %q through a symlinked folder", data)
	}
}

func TestConcurrentUpdatesHaveOneWinner(t *testing.T) {
	s := newStore(t)
	a := create(t, s, "Page", "one")
	var wg sync.WaitGroup
	results := make([]error, 8)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, results[i] = s.Publish(a.Slug, 1, a.Meta, page("two"))
		}()
	}
	wg.Wait()
	won := 0
	for _, err := range results {
		if err == nil {
			won++
		}
	}
	if won != 1 {
		t.Fatalf("%d updates won", won)
	}
}

func TestCollect(t *testing.T) {
	root := fsutil.Resolve(t.TempDir())
	outside := fsutil.Resolve(t.TempDir())
	put := func(path, text string) string {
		os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	roots := []string{root}
	single := put(filepath.Join(root, "report.html"), "hi")
	if files, err := Collect(single, roots, 100); err != nil || len(files) != 1 || files[0].Path != IndexName {
		t.Fatalf("%v %v", files, err)
	}
	site := filepath.Join(root, "site")
	put(filepath.Join(site, IndexName), "hi")
	put(filepath.Join(site, "js", "a.js"), "1")
	put(filepath.Join(site, ".DS_Store"), "")
	files, err := Collect(site, roots, 100)
	var names []string
	for _, f := range files {
		names = append(names, f.Path)
	}
	if err != nil || !slices.Equal(names, []string{IndexName, "js/a.js"}) {
		t.Fatalf("%v %v", names, err)
	}

	_, err = Collect(site, roots, 2)
	wantErr(t, err, "cap")
	_, err = Collect(site, nil, 100)
	wantErr(t, err, "ENGRAM_ATTACH_ROOTS")
	_, err = Collect("site", roots, 100)
	wantErr(t, err, "absolute")
	_, err = Collect(put(filepath.Join(outside, "x.html"), ""), roots, 100)
	wantErr(t, err, "outside")
	_, err = Collect(put(filepath.Join(root, "x.txt"), ""), roots, 100)
	wantErr(t, err, ".html file")
	_, err = Collect(filepath.Join(site, "js"), roots, 100)
	wantErr(t, err, "no index.html")

	link := filepath.Join(site, "js", "link.js")
	os.Symlink(filepath.Join(outside, "x.html"), link)
	_, err = Collect(site, roots, 100)
	wantErr(t, err, "symlink")
	os.Remove(link)
	put(filepath.Join(site, ".env"), "A=1")
	_, err = Collect(site, roots, 100)
	wantErr(t, err, ".env does not belong")
}

func TestNewArtifactAppearsWithItsRecord(t *testing.T) {
	s := newStore(t)
	files := page("x")
	for i := range 30 {
		files = append(files, File{fmt.Sprintf("f%d.js", i), []byte("1")})
	}
	done := make(chan error)
	go func() {
		_, err := s.Publish("x-1", 0, Meta{Title: "X"}, files)
		done <- err
	}()
	for {
		select {
		case err := <-done:
			list, _, _ := s.List()
			if err != nil || len(list) != 1 {
				t.Fatalf("%v %v", list, err)
			}
			_, err = s.Publish("x-1", 0, Meta{Title: "X"}, files)
			wantErr(t, err, "already exists")
			if entries, _ := os.ReadDir(s.dir); len(entries) != 1 {
				t.Fatalf("left behind: %v", entries)
			}
			return
		default:
			if _, warnings, err := s.List(); err != nil || len(warnings) != 0 {
				t.Fatalf("half an artifact was listed: %v %v", warnings, err)
			}
		}
	}
}
