package server

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/noaahh/engram/internal/artifact"
	"github.com/noaahh/engram/internal/artifactweb"
	"github.com/noaahh/engram/internal/config"
	"github.com/noaahh/engram/internal/fsutil"
	"github.com/noaahh/engram/internal/textutil"
	"github.com/noaahh/engram/internal/vault"
)

const artifactInstructions = "\n\nArtifacts: publish reports, dashboards, mockups and other pages worth keeping " +
	"with artifact_publish. Search memory first; if the page exists, publish a new version of it."

type artifactPublishArgs struct {
	Title       *string `json:"title"`
	Summary     *string `json:"summary"`
	Path        *string `json:"path"`
	HTML        *string `json:"html"`
	Source      *string `json:"source"`
	Slug        *string `json:"slug"`
	BaseVersion *int    `json:"base_version"`
}

type artifactGetArgs struct {
	Slug     string  `json:"slug"`
	Version  *int    `json:"version"`
	File     *string `json:"file"`
	FromLine int     `json:"from_line"`
	MaxLines int     `json:"max_lines"`
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return textutil.Strip(*s)
}

// maxArtifactBytes caps one version, all files together.
const maxArtifactBytes = 32 << 20

// ArtifactPublish publishes a page, as a new artifact or as the next version
// of one, and writes the note that makes it searchable.
func (s *Server) ArtifactPublish(a artifactPublishArgs) (string, error) {
	slug, summary := deref(a.Slug), deref(a.Summary)
	if slug == "" && a.BaseVersion != nil {
		return "", vault.Errorf("base_version goes with slug")
	}
	if slug != "" && a.BaseVersion == nil {
		return "", vault.Errorf("publishing over %s needs base_version, the live version artifact_get shows", slug)
	}
	if slug == "" && summary == "" {
		return "", vault.Errorf("summary is required for a new artifact; without one nobody finds it again")
	}
	if (deref(a.Path) == "") == (deref(a.HTML) == "") {
		return "", vault.Errorf("pass either path or html")
	}
	var files []artifact.File
	if a.HTML != nil && deref(a.HTML) != "" {
		files = []artifact.File{{Path: artifact.IndexName, Data: []byte(*a.HTML)}}
	} else {
		var err error
		if files, err = artifact.Collect(deref(a.Path), s.Config.AttachRoots, maxArtifactBytes); err != nil {
			return "", err
		}
	}
	// Before the lock, since it reads every byte.
	if err := s.Artifacts.CheckFiles(files); err != nil {
		return "", err
	}

	var result string
	var warnings []string
	err := func() error {
		// Held across the files and the note, so two publishes cannot leave
		// the note describing the older one. The store's own lock nests inside.
		s.vaultLock.Lock()
		defer s.vaultLock.Unlock()
		if s.Sync.Enabled() {
			warnings = append(warnings, s.Sync.PullLocked("pre-publish").Warnings...)
		}
		meta := artifact.Meta{Title: deref(a.Title), Source: deref(a.Source)}
		base := 0
		var err error
		if slug == "" {
			if err := artifact.CheckMeta(meta); err != nil {
				return err
			}
			if slug, err = s.Artifacts.NewSlug(meta.Title); err != nil {
				return err
			}
		} else {
			old, err := s.Artifacts.Get(slug)
			if err != nil {
				return err
			}
			if err := artifact.CheckBase(old, *a.BaseVersion); err != nil {
				return err
			}
			base = *a.BaseVersion
			if meta.Title == "" {
				meta.Title = old.Title
			}
			if meta.Source == "" {
				meta.Source = old.Source
			}
		}
		// Everything that can be refused is refused before the page goes live.
		note, text, err := s.artifactNote(slug, meta, base+1, summary)
		if err != nil {
			return err
		}
		meta.Note = s.Vault.Rel(note)
		published, err := s.Artifacts.Publish(slug, base, meta, files)
		if err != nil {
			return err
		}
		n := published.Live().N
		result = fmt.Sprintf("published %s version %d\nurl: %s\nnote: %s\nto change it, publish with slug=%s and base_version=%d",
			slug, n, s.artifactURL(slug), meta.Note, slug, n)

		select {
		case s.previewDue <- struct{}{}:
		default: // already due
		}

		// The page is live from here on, so a failure is a warning.
		err = os.MkdirAll(filepath.Dir(note), 0o777)
		if err == nil {
			err = fsutil.AtomicWrite(note, []byte(text))
		}
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("the page is live, but its note was not written (%v); publish again to retry", err))
			return nil
		}
		result += ", " + s.Search.ReindexAfterWrite()
		if s.Sync.Enabled() {
			post := s.Sync.CommitAndPushLocked([]string{note}, fmt.Sprintf("engram: publish %s version %d", slug, n))
			warnings = append(warnings, post.Warnings...)
		}
		_, body := vault.Frontmatter(text)
		if len(vault.Outlinks(body)) == 0 {
			warnings = append(warnings, "the note links to nothing; connect it to related notes with [[wikilinks]] in the summary")
		}
		return nil
	}()
	if err != nil {
		return "", err
	}
	s.SyncResources()
	return joinWarnings(result, append(warnings, vault.StyleWarnings(summary)...)), nil
}

func (s *Server) artifactURL(slug string) string { return s.Config.ArtifactsURL + "/a/" + slug }

var (
	unsafeInTitle = regexp.MustCompile(`[\\/:*?"<>|#^\[\]]+`)
	ownedKeyRE    = regexp.MustCompile(`^["']?(artifact|url|version|source)["']?\s*:`)
)

// artifactNote returns the path and the new text of an artifact's note,
// checked like any other note and not yet written.
func (s *Server) artifactNote(slug string, meta artifact.Meta, version int, summary string) (string, string, error) {
	path, text, err := s.findArtifactNote(slug)
	if err != nil {
		return "", "", err
	}
	// A quoted Go string is a valid double-quoted YAML one.
	quoted := strconv.Quote
	owned := []string{"artifact: " + slug, "url: " + quoted(s.artifactURL(slug)), fmt.Sprintf("version: %d", version)}
	if meta.Source != "" {
		owned = append(owned, "source: "+quoted(meta.Source))
	}
	var baseline *string
	if path == "" {
		if summary == "" {
			summary = meta.Title
		}
		name := strings.Trim(strings.Join(strings.Fields(unsafeInTitle.ReplaceAllString(meta.Title, " ")), " "), ". ")
		if name == "" {
			name = slug
		}
		// Leaves room for the slug under the 255 bytes a file name may have.
		for len(name) > 120 {
			_, n := utf8.DecodeLastRuneInString(name)
			name = strings.TrimRight(name[:len(name)-n], " .")
		}
		for _, n := range []string{name, name + " " + slug} {
			path = s.Vault.Join(config.ArtifactsNotesDir + "/" + n + ".md")
			if !fsutil.Exists(path) && !fsutil.IsSymlink(path) {
				break
			}
		}
		if fsutil.Exists(path) || fsutil.IsSymlink(path) {
			return "", "", vault.Errorf("%s exists and describes something else", s.Vault.Rel(path))
		}
		text = "---\ncreated: " + time.Now().Format("2006-01-02") + "\n" + strings.Join(owned, "\n") + "\n---\n\n" + summary + "\n"
	} else {
		previous := text
		baseline = &previous
		text = rewriteNote(text, owned, summary)
	}
	if err := s.Vault.CheckWritable(s.Vault.Rel(path)); err != nil {
		return "", "", err
	}
	if path, err = s.Vault.Contained(path); err != nil {
		return "", "", err
	}
	if len(text) > s.Config.MaxNoteBytes {
		return "", "", vault.Errorf("note exceeds the %dKB size cap", s.Config.MaxNoteBytes/1024)
	}
	if err := vault.CheckSecrets(text, baseline); err != nil {
		return "", "", err
	}
	if _, err := vault.StrictFrontmatter(text); err != nil {
		return "", "", err
	}
	return path, text, nil
}

// findArtifactNote finds the note by its frontmatter rather than its name,
// because people rename and move notes. A conflict copy the sync left counts
// only if there is no other. An empty path means there is none.
func (s *Server) findArtifactNote(slug string) (path, text string, err error) {
	for _, p := range s.Vault.IterNotes() {
		raw, err := s.Vault.ReadNote(p)
		if err != nil || !strings.Contains(string(raw), slug) {
			continue
		}
		t, err := textutil.DecodeStrict(raw)
		if err != nil {
			continue
		}
		meta, _ := vault.Frontmatter(strings.ReplaceAll(t, "\r\n", "\n"))
		if v, _ := meta.Get("artifact"); v != slug {
			continue
		}
		if !strings.Contains(fsutil.Name(p), ".conflict-") {
			return p, t, nil
		}
		if path == "" {
			path, text = p, t
		}
	}
	return path, text, nil
}

// rewriteNote replaces the frontmatter lines engram owns and, when given, the
// body. Everything else people or agents added stays as it is. The text has
// frontmatter, or findArtifactNote would not have matched it.
func rewriteNote(text string, owned []string, summary string) string {
	crlf := strings.Contains(text, "\r\n")
	text = strings.ReplaceAll(text, "\r\n", "\n")
	end := 4 + strings.Index(text[4:], "\n---")
	var kept []string
	skipping := false
	for _, line := range strings.Split(text[4:end], "\n") {
		// An owned value someone wrapped over several lines goes as a whole.
		continuation := line == "" || strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")
		if skipping = ownedKeyRE.MatchString(line) || skipping && continuation; !skipping {
			kept = append(kept, line)
		}
	}
	body := text[end:]
	if summary != "" {
		body = "\n---\n\n" + summary + "\n"
	}
	text = "---\n" + strings.Join(append(kept, owned...), "\n") + body
	if crlf {
		text = strings.ReplaceAll(text, "\n", "\r\n")
	}
	return text
}

// ArtifactGet describes an artifact, or returns one of its files.
func (s *Server) ArtifactGet(in artifactGetArgs) (string, error) {
	if in.FromLine < 1 || in.MaxLines < 1 {
		return "", vault.Errorf("from_line and max_lines must be at least 1")
	}
	a, err := s.Artifacts.Get(textutil.Strip(in.Slug))
	if err != nil {
		return "", err
	}
	v := a.Live()
	if in.Version != nil {
		var ok bool
		if v, ok = a.Version(*in.Version); !ok {
			return "", vault.NotFoundf("%s has no version %d; the live one is %d", a.Slug, *in.Version, a.Live().N)
		}
	}
	if file := deref(in.File); file != "" {
		data, err := s.Artifacts.ReadFile(a.Slug, v.N, file)
		if err != nil {
			return "", err
		}
		text, err := textutil.DecodeStrict(data)
		if err != nil || strings.Contains(text, "\x00") {
			return "", vault.Errorf("%s is not a text file", file)
		}
		lines := textutil.Splitlines(text)
		out := []string{fmt.Sprintf("# %s version %d: %s (%d lines)", a.Slug, v.N, file, len(lines))}
		for i := in.FromLine - 1; i < len(lines) && i < in.FromLine-1+in.MaxLines; i++ {
			out = append(out, fmt.Sprintf("%d\t%s", i+1, lines[i]))
		}
		return strings.Join(out, "\n"), nil
	}
	note := a.Note
	if path, _, _ := s.findArtifactNote(a.Slug); path != "" {
		note = s.Vault.Rel(path)
	}
	out := []string{"# " + a.Title, "slug: " + a.Slug, "url: " + s.artifactURL(a.Slug), "note: " + note}
	if a.Source != "" {
		out = append(out, "source: "+a.Source)
	}
	out = append(out, fmt.Sprintf("live version: %d", a.Live().N), "\n## Versions")
	for _, v := range a.Versions {
		out = append(out, fmt.Sprintf("- %d, %s, %d bytes", v.N, v.Created.Format("2006-01-02 15:04 UTC"), v.Bytes))
	}
	out = append(out, fmt.Sprintf("\n## Files in version %d", v.N))
	for _, f := range v.Files {
		out = append(out, "- "+f)
	}
	return strings.Join(out, "\n"), nil
}

func (s *Server) artifactDoctorLines() []string {
	c := s.Config
	switch {
	case c.ArtifactsDir == "":
		return nil
	case !c.ArtifactsEnabled():
		return []string{"artifacts: off in this process; they need the http transport"}
	case s.Artifacts == nil:
		return []string{fmt.Sprintf("artifacts: FAILED to open %s: %v", c.ArtifactsDir, s.artifactsErr)}
	}
	list, warnings, err := s.Artifacts.List()
	if err != nil {
		return []string{fmt.Sprintf("artifacts: FAILED to list %s: %v", c.ArtifactsDir, err)}
	}
	lines := []string{fmt.Sprintf("artifacts: %d in %s, served at %s", len(list), c.ArtifactsDir, c.ArtifactsURL)}
	for _, w := range warnings {
		lines = append(lines, "artifacts: WARNING "+w)
	}
	return lines
}

// listenArtifacts opens the pages' own port, or returns nil when artifacts
// are off.
func (s *Server) listenArtifacts() (net.Listener, error) {
	if !s.Config.ArtifactsEnabled() {
		return nil, nil
	}
	if s.Artifacts == nil {
		return nil, fmt.Errorf("cannot open ENGRAM_ARTIFACTS_DIR: %w", s.artifactsErr)
	}
	ln, err := net.Listen("tcp", ListenAddress(s.Config.ArtifactsHost, s.Config.ArtifactsPort))
	if err != nil {
		return nil, fmt.Errorf("cannot serve artifacts: %w", err)
	}
	return ln, nil
}

// artifactHandler answers for the names the pages are opened by. The bound
// address is one of them, because ENGRAM_ARTIFACTS_HOST may be a name that
// resolves to it, and the preview worker uses the address.
func (s *Server) artifactHandler(addr net.Addr) http.Handler {
	hosts := []string{"127.0.0.1", "localhost", "::1", strings.Trim(s.Config.ArtifactsHost, "[]")}
	if host, _, err := net.SplitHostPort(addr.String()); err == nil {
		hosts = append(hosts, host)
	}
	if u, err := url.Parse(s.Config.ArtifactsURL); err == nil {
		hosts = append(hosts, u.Hostname())
	}
	return artifactweb.Handler(s.Artifacts, hosts)
}
