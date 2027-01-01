// Package server implements engram's memory_* tools and memory:// resources
// over a vault, and serves them over MCP on stdio or streamable HTTP.
package server

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/noaahh/engram/internal/artifact"
	"github.com/noaahh/engram/internal/config"
	"github.com/noaahh/engram/internal/cryptsync"
	"github.com/noaahh/engram/internal/fsutil"
	"github.com/noaahh/engram/internal/gitsync"
	"github.com/noaahh/engram/internal/search"
	"github.com/noaahh/engram/internal/textutil"
	"github.com/noaahh/engram/internal/vault"
	"github.com/noaahh/engram/internal/vaultsync"
	"github.com/noaahh/engram/internal/version"
)

const (
	// WeakMatchScore is the best qmd query score below which memory_context
	// flags low confidence when reranking is on.
	WeakMatchScore = 0.77
	// GracefulShutdown is how long open connections get once a stop signal arrives.
	GracefulShutdown = 2 * time.Second
)

// HTTP timeouts, variables so tests can shorten them: how long a keep-alive
// connection may wait for its next request, and how long a client may take
// to send a whole request, body included.
var (
	IdleTimeout = 2 * time.Minute
	ReadTimeout = time.Minute
)

var contextModes = []string{"search", "query"}

// EditOp is one exact-text replacement.
type EditOp struct {
	Old        string `json:"old"`
	New        string `json:"new"`
	ReplaceAll bool   `json:"replace_all"`
}

// Server holds the vault, search backend and sync, and the MCP server that
// exposes them.
type Server struct {
	Config *config.Config
	Vault  *vault.Vault
	Search *search.Backend
	Sync   vaultsync.Syncer
	// Artifacts is nil unless this server publishes and serves artifacts.
	Artifacts *artifact.Store
	MCP       *mcp.Server
	// Logger receives what the server reports on its own, such as a panic
	// recovered in a request handler. It writes to stderr.
	Logger *log.Logger

	vaultLock sync.Mutex

	artifactsErr error         // why Artifacts could not be opened
	previewDue   chan struct{} // wakes the preview worker after a publish

	startupCode string
	codeDigest  func() string

	resMu         sync.Mutex
	resources     map[string]bool
	resourceList  []noteResource
	resourceByURI map[string]int
}

// New builds a server for cfg. Nothing runs until Start.
func New(cfg *config.Config) *Server {
	cfg.Normalize()
	s := &Server{
		Config:        cfg,
		Vault:         vault.New(cfg),
		Search:        search.NewBackend(cfg),
		Logger:        log.New(os.Stderr, "engram: ", log.LstdFlags),
		codeDigest:    executableDigest,
		resources:     map[string]bool{},
		resourceByURI: map[string]int{},
		previewDue:    make(chan struct{}, 1),
	}
	if cfg.CryptSync {
		s.Sync = cryptsync.New(cfg, &s.vaultLock, s.handlePullChanged)
	} else {
		s.Sync = gitsync.New(cfg, &s.vaultLock, s.handlePullChanged)
	}
	s.startupCode = s.codeDigest()
	instructions := cfg.Instructions
	if cfg.ArtifactsEnabled() {
		store, err := artifact.Open(cfg.ArtifactsDir, cfg.MaxArtifactBytes)
		if err != nil {
			s.artifactsErr = err
		} else {
			s.Artifacts = store
			if !cfg.ReadOnly {
				instructions += artifactInstructions
			}
		}
	}
	s.MCP = mcp.NewServer(&mcp.Implementation{Name: cfg.ServerName, Version: version.Version}, &mcp.ServerOptions{
		Instructions: instructions,
		// The capabilities the Python version declared: tools, resources and an
		// empty prompt list, none of them sending list_changed.
		Capabilities: &mcp.ServerCapabilities{
			Tools:     &mcp.ToolCapabilities{},
			Resources: &mcp.ResourceCapabilities{},
			Prompts:   &mcp.PromptCapabilities{},
		},
	})
	s.MCP.AddReceivingMiddleware(s.resourceMiddleware)
	s.registerTools()
	return s
}

// executableDigest identifies the binary on disk, so a server whose binary
// was replaced (go install, a Nix rebuild) can say it runs outdated code.
func executableDigest() string {
	exe, err := os.Executable()
	if err != nil {
		return "unknown"
	}
	st, err := os.Stat(exe)
	if err != nil {
		return "missing"
	}
	return fmt.Sprintf("%s|%d|%d|%v", exe, st.Size(), st.ModTime().UnixNano(), inode(st))
}

// handlePullChanged refreshes the lexical index and the resource list after a
// git pull brought in new commits. It runs with the vault lock held.
func (s *Server) handlePullChanged() {
	s.Search.ReindexAfterWrite()
	s.SyncResources()
}

// Start starts background services: the qmd supervisor and the git puller.
func (s *Server) Start(waitForSearch bool) {
	s.SyncResources()
	s.Search.Start(waitForSearch)
	if s.Sync.Enabled() {
		s.Sync.Pull("startup")
		s.Sync.Start()
	}
}

// Stop stops all background services and child processes. The supervised
// qmd goes first: stopping sync can wait out a git command, and service
// managers allow only a few seconds before SIGKILL, which would leave qmd
// running without its parent.
func (s *Server) Stop() {
	s.Search.Stop()
	s.Sync.Stop()
}

// StaleCodeWarning is non-empty when the binary changed since start-up.
func (s *Server) StaleCodeWarning() string {
	if s.codeDigest() == s.startupCode {
		return ""
	}
	return fmt.Sprintf("WARNING: this %s server is running outdated code; "+
		"restart the server to load the updated binary.", s.Config.ServerName)
}

func (s *Server) freshPrefix() string {
	if note := s.StaleCodeWarning(); note != "" {
		return note + "\n"
	}
	return ""
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func joinWarnings(result string, warnings []string) string {
	if len(warnings) == 0 {
		return result
	}
	var sb strings.Builder
	sb.WriteString(result)
	sb.WriteString("\nWARNINGS:")
	for _, w := range warnings {
		sb.WriteString("\n- ")
		sb.WriteString(w)
	}
	return sb.String()
}

// structureProblems lists hard structural problems for a note in the notes
// folder. Malformed frontmatter is an error, unless lenient, where it counts
// as a problem.
func (s *Server) structureProblems(rel, content string, lenient bool) ([]string, error) {
	notesDir := s.Config.NotesDir
	if !s.Vault.InFolder(rel, notesDir) {
		return nil, nil
	}
	meta, err := vault.StrictFrontmatter(content)
	if err != nil {
		if !lenient {
			return nil, err
		}
		return []string{"malformed frontmatter"}, nil
	}
	var problems []string
	if len(meta.Keys) == 0 {
		problems = append(problems, fmt.Sprintf("no frontmatter; %s/ entries need YAML frontmatter", notesDir))
	}
	categories, _ := meta.Get("categories")
	up, _ := meta.Get("up")
	if len(vault.Outlinks(content)) == 0 && !vault.Truthy(categories) && !vault.Truthy(up) {
		problems = append(problems, "orphan: add a wikilink, a category, or an up parent")
	}
	return problems, nil
}

// MemorySchema returns the vault's rules file (AGENTS.md by default).
func (s *Server) MemorySchema() (string, error) {
	schemaPath, err := s.Vault.Contained(s.Vault.Join(s.Config.SchemaFile))
	if err != nil {
		return "", err
	}
	if !fsutil.IsFile(schemaPath) {
		return "", vault.NotFoundf("schema file %s not found in %s", textutil.Repr(s.Config.SchemaFile), s.Vault.Root)
	}
	data, err := vault.ReadRegularFile(schemaPath, -1)
	if err != nil {
		return "", err
	}
	return textutil.DecodeStrict(data)
}

// MemorySearch searches the vault through qmd and returns vault-relative paths with scores.
func (s *Server) MemorySearch(query, mode string, limit int) (string, error) {
	prefix := s.freshPrefix()
	hits, err := s.Search.Search(query, mode, limit)
	if err != nil {
		return "", err
	}
	lines := make([]string, 0, len(hits))
	for _, hit := range hits {
		real := hit.Path
		if p, err := s.Vault.Resolve(hit.Path); err == nil {
			real = s.Vault.Rel(p)
		}
		lines = append(lines, fmt.Sprintf("%.2f\t%s\t(%s)", hit.Score, real, hit.DocID))
	}
	if len(lines) == 0 {
		return prefix + "no results", nil
	}
	return prefix + strings.Join(lines, "\n"), nil
}

// MemoryGet reads a note with line numbers, its sha256 and the notes linking to it.
func (s *Server) MemoryGet(note string, fromLine, maxLines int) (string, error) {
	if fromLine < 1 || maxLines < 1 {
		return "", vault.Errorf("from_line and max_lines must be at least 1")
	}
	prefix := s.freshPrefix()
	path, err := s.Vault.Resolve(note)
	if err != nil {
		return "", err
	}
	// One read for both the digest and the text, so they describe the same bytes.
	data, err := s.Vault.ReadNote(path)
	if err != nil {
		return "", err
	}
	digest := sha256Hex(data)
	text := textutil.Splitlines(textutil.DecodeReplace(data))
	var numbered []string
	for i := fromLine - 1; i < len(text) && i < fromLine-1+maxLines; i++ {
		numbered = append(numbered, fmt.Sprintf("%d\t%s", i+1, text[i]))
	}
	graph := s.Vault.BuildGraph()
	var linked []string
	for p := range graph.Back[strings.ToLower(fsutil.Stem(path))] {
		if p != path {
			linked = append(linked, fsutil.Stem(p))
		}
	}
	sort.Strings(linked)
	from := "nothing"
	if len(linked) > 0 {
		from = strings.Join(linked, ", ")
	}
	header := fmt.Sprintf("# %s (%d lines)\nsha256: %s\nlinked from: %s\n", s.Vault.Rel(path), len(text), digest, from)
	return prefix + header + strings.Join(numbered, "\n"), nil
}

// MemoryEdit applies exact-text replacements to one note, all or nothing.
func (s *Server) MemoryEdit(note string, old, new *string, replaceAll bool, edits []EditOp) (string, error) {
	changes := append([]EditOp(nil), edits...)
	if old != nil && *old != "" {
		n := ""
		if new != nil {
			n = *new
		}
		changes = append(changes, EditOp{Old: *old, New: n, ReplaceAll: replaceAll})
	}
	if len(changes) == 0 {
		return "", vault.Errorf("pass old/new or a non-empty edits list")
	}
	for _, c := range changes {
		if c.Old == "" {
			return "", vault.Errorf("each edit needs a non-empty old string and a new string")
		}
	}

	var syncWarnings []string
	result, err := func() (string, error) {
		// Deferred, so a panic recovered further up cannot leave the vault locked.
		s.vaultLock.Lock()
		defer s.vaultLock.Unlock()
		if s.Sync.Enabled() {
			syncWarnings = append(syncWarnings, s.Sync.PullLocked("pre-edit").Warnings...)
		}
		path, err := s.Vault.Resolve(note)
		if err != nil {
			return "", err
		}
		rel := s.Vault.Rel(path)
		if err := s.Vault.CheckWritable(rel); err != nil {
			return "", err
		}
		raw, err := s.Vault.ReadNote(path)
		if err != nil {
			return "", err
		}
		// Work on the raw text so CRLF line endings survive the round trip.
		text, err := textutil.DecodeStrict(raw)
		if err != nil {
			return "", err
		}
		updated, replaced := text, 0
		for n, c := range changes {
			count := strings.Count(updated, c.Old)
			if count == 0 {
				return "", vault.Errorf("edit %d: old string not found; read the note with memory_get first", n+1)
			}
			if count > 1 && !c.ReplaceAll {
				return "", vault.Errorf("edit %d: old string matches %d times; extend it or pass replace_all", n+1, count)
			}
			if c.ReplaceAll {
				updated = strings.ReplaceAll(updated, c.Old, c.New)
				replaced += count
			} else {
				updated = strings.Replace(updated, c.Old, c.New, 1)
				replaced++
			}
		}
		// Judge the note as it will be, against how it was: an edit must not add a
		// secret (even one assembled from existing text) or a structural problem.
		if err := vault.CheckSecrets(updated, &text); err != nil {
			return "", err
		}
		before, _ := s.structureProblems(rel, text, true)
		after, err := s.structureProblems(rel, updated, false)
		if err != nil {
			return "", err
		}
		var added []string
		for _, p := range after {
			if !containsStr(before, p) {
				added = append(added, p)
			}
		}
		if len(added) > 0 {
			return "", vault.Errorf("%s", strings.Join(added, "; "))
		}
		if len(updated) > s.Config.MaxNoteBytes {
			return "", vault.Errorf("note would exceed the %dKB size cap", s.Config.MaxNoteBytes/1024)
		}
		if err := fsutil.AtomicWrite(path, []byte(updated)); err != nil {
			return "", err
		}
		newSHA := sha256Hex([]byte(updated))
		indexLine := s.Search.ReindexAfterWrite()
		if s.Sync.Enabled() {
			post := s.Sync.CommitAndPushLocked([]string{path}, "engram: edit "+filepath.ToSlash(rel))
			syncWarnings = append(syncWarnings, post.Warnings...)
		}
		plural := "s"
		if replaced == 1 {
			plural = ""
		}
		return fmt.Sprintf("edited %s (%d replacement%s, sha256 %s), %s", rel, replaced, plural, newSHA, indexLine), nil
	}()
	if err != nil {
		return "", err
	}
	news := make([]string, len(changes))
	for i, c := range changes {
		news[i] = c.New
	}
	warnings := append(vault.StyleWarnings(strings.Join(news, "\n")), syncWarnings...)
	return joinWarnings(result, warnings), nil
}

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// savePath checks a memory_save path and returns it vault-relative.
func (s *Server) savePath(path string) (string, error) {
	parts := fsutil.PathParts(path)
	if len(parts) == 0 || parts[0] == "/" || containsStr(parts, "..") {
		return "", vault.Errorf("path must be vault-relative")
	}
	if fsutil.Suffix(path) != ".md" {
		return "", vault.Errorf("only .md notes")
	}
	rel := fsutil.Normalize(path)
	if err := s.Vault.CheckWritable(rel); err != nil {
		return "", err
	}
	return rel, nil
}

// MemorySave creates a note, or overwrites one when given the sha256 last read.
// Structural problems are errors; style issues come back as warnings.
func (s *Server) MemorySave(path, content string, expectedSHA *string) (string, error) {
	rel, err := s.savePath(path)
	if err != nil {
		return "", err
	}
	if len(content) > s.Config.MaxNoteBytes {
		return "", vault.Errorf("note exceeds the %dKB size cap", s.Config.MaxNoteBytes/1024)
	}
	if err := vault.CheckSecrets(content, nil); err != nil {
		return "", err
	}
	problems, err := s.structureProblems(rel, content, false)
	if err != nil {
		return "", err
	}
	_, body := vault.Frontmatter(content)
	if len(problems) > 0 {
		return "", vault.Errorf("%s", strings.Join(problems, "; "))
	}
	warnings := vault.StyleWarnings(body)
	expected := ""
	if expectedSHA != nil {
		expected = *expectedSHA
	}

	var syncWarnings []string
	var existed bool
	newSHA, indexLine, err := func() (string, string, error) {
		// Deferred, so a panic recovered further up cannot leave the vault locked.
		s.vaultLock.Lock()
		defer s.vaultLock.Unlock()
		if s.Sync.Enabled() {
			syncWarnings = append(syncWarnings, s.Sync.PullLocked("pre-save").Warnings...)
		}
		target := s.Vault.Join(rel)
		existed = fsutil.Exists(target) || fsutil.IsSymlink(target)
		if existed {
			t, err := s.Vault.Contained(target)
			if err != nil {
				return "", "", err
			}
			target = t
			current, err := vault.ReadRegularFile(target, -1)
			if err != nil {
				return "", "", err
			}
			currentSHA := sha256Hex(current)
			if expected == "" {
				return "", "", vault.Errorf("overwriting existing note %s requires expected_sha256; "+
					"read the note with memory_get first", rel)
			}
			want := strings.ToLower(textutil.Strip(expected))
			if want != currentSHA {
				return "", "", vault.Errorf("sha256 mismatch for %s (expected %s..., current is %s...); "+
					"re-read with memory_get before overwriting", rel, truncateRunes(want, 12), currentSHA[:12])
			}
		} else {
			if expected != "" {
				return "", "", vault.Errorf("expected_sha256 was provided, but %s does not exist", rel)
			}
			t, err := s.Vault.Contained(target)
			if err != nil {
				return "", "", err
			}
			target = t
			if similar := s.Vault.SimilarNotes(rel); len(similar) > 0 {
				warnings = append(warnings, "similar notes exist: "+wikilinks(similar)+
					"; extend the canonical one instead if it covers this")
			}
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o777); err != nil {
			return "", "", err
		}
		if err := fsutil.AtomicWrite(target, []byte(content)); err != nil {
			return "", "", err
		}
		newSHA := sha256Hex([]byte(content))
		indexLine := s.Search.ReindexAfterWrite()
		if s.Sync.Enabled() {
			verb := "create"
			if existed {
				verb = "update"
			}
			post := s.Sync.CommitAndPushLocked([]string{target}, "engram: "+verb+" "+rel)
			syncWarnings = append(syncWarnings, post.Warnings...)
		}
		return newSHA, indexLine, nil
	}()
	if err != nil {
		return "", err
	}
	s.SyncResources()
	verb := "created"
	if existed {
		verb = "updated"
	}
	result := fmt.Sprintf("%s %s (%d lines, sha256 %s), %s", verb, rel, len(textutil.Splitlines(content)), newSHA, indexLine)
	return joinWarnings(result, append(warnings, syncWarnings...)), nil
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

func wikilinks(titles []string) string {
	out := make([]string, len(titles))
	for i, t := range titles {
		out[i] = "[[" + t + "]]"
	}
	return strings.Join(out, ", ")
}

var isoDate = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)

// MemoryAppendDaily appends a paragraph to the daily note's Notes section,
// creating the note if missing.
func (s *Server) MemoryAppendDaily(text string, date *string) (string, error) {
	day := time.Now().Format("2006-01-02")
	if date != nil && *date != "" {
		if !isoDate.MatchString(*date) {
			return "", vault.Errorf("date must be a real YYYY-MM-DD date")
		}
		if _, err := time.Parse("2006-01-02", *date); err != nil {
			return "", vault.Errorf("date must be a real YYYY-MM-DD date")
		}
		day = *date
	}
	if err := vault.CheckSecrets(text, nil); err != nil {
		return "", err
	}
	entry := textutil.Strip(text) + "\n"
	dailyDir := s.Config.DailyDir
	rel := fsutil.Normalize(dailyDir + "/" + day + ".md")
	if err := s.Vault.CheckWritable(rel); err != nil {
		return "", err
	}
	limit := s.Config.MaxNoteBytes
	if len(entry) > limit {
		return "", vault.Errorf("entry exceeds the %dKB note size cap", limit/1024)
	}

	var syncWarnings []string
	verdict, indexLine, err := func() (string, string, error) {
		// Deferred, so a panic recovered further up cannot leave the vault locked.
		s.vaultLock.Lock()
		defer s.vaultLock.Unlock()
		if s.Sync.Enabled() {
			syncWarnings = append(syncWarnings, s.Sync.PullLocked("pre-daily").Warnings...)
		}
		path := s.Vault.Join(rel)
		var content, verdict string
		if !fsutil.Exists(path) && !fsutil.IsSymlink(path) {
			p, err := s.Vault.Contained(path)
			if err != nil {
				return "", "", err
			}
			path = p
			content = "---\ntags:\n  - daily\n---\n\n## Notes\n\n" + entry
			verdict = fmt.Sprintf("created %s/%s.md", dailyDir, day)
		} else {
			p, err := s.Vault.Contained(path)
			if err != nil {
				return "", "", err
			}
			path = p
			raw, err := s.Vault.ReadNote(path)
			if err != nil {
				return "", "", err
			}
			original, err := textutil.DecodeStrict(raw)
			if err != nil {
				return "", "", err
			}
			nl := "\n"
			if strings.Contains(original, "\r\n") {
				nl = "\r\n"
			}
			line := strings.ReplaceAll(entry, "\n", nl)
			marker := nl + "---" + nl
			notesIdx := strings.Index(original, "## Notes")
			cut := -1
			if notesIdx != -1 {
				if i := strings.Index(original[notesIdx:], marker); i != -1 {
					cut = notesIdx + i
				}
			}
			if cut != -1 {
				content = original[:cut] + nl + line + original[cut:]
			} else {
				content = textutil.RStrip(original) + nl + nl + line
			}
			if err := vault.CheckSecrets(content, &original); err != nil {
				return "", "", err
			}
			verdict = fmt.Sprintf("appended to %s/%s.md", dailyDir, day)
		}
		if len(content) > limit {
			return "", "", vault.Errorf("%s/%s.md would exceed the %dKB note size cap", dailyDir, day, limit/1024)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o777); err != nil {
			return "", "", err
		}
		if err := fsutil.AtomicWrite(path, []byte(content)); err != nil {
			return "", "", err
		}
		indexLine := s.Search.ReindexAfterWrite()
		if s.Sync.Enabled() {
			post := s.Sync.CommitAndPushLocked([]string{path}, fmt.Sprintf("engram: append %s/%s.md", dailyDir, day))
			syncWarnings = append(syncWarnings, post.Warnings...)
		}
		return verdict, indexLine, nil
	}()
	if err != nil {
		return "", err
	}
	s.SyncResources()
	return joinWarnings(verdict+", "+indexLine, syncWarnings), nil
}

// MemoryAttach copies a file from an allowed folder into the attachments
// folder and returns the embed string.
// beforeAttachOpen runs between memory_attach's checks on the source path and
// the open; tests use it to change the path in that gap.
var beforeAttachOpen = func() {}

func (s *Server) MemoryAttach(sourcePath string, name *string) (string, error) {
	roots := s.Config.AttachRoots
	if len(roots) == 0 {
		return "", vault.Errorf("memory_attach is disabled; set ENGRAM_ATTACH_ROOTS to allow it")
	}
	src := fsutil.ExpandUser(sourcePath)
	if !fsutil.IsAbs(src) {
		return "", vault.Errorf("source_path must be an absolute path")
	}
	if fsutil.IsSymlink(src) {
		return "", vault.Errorf("%s is a symlink; attach the real file", fsutil.Name(src))
	}
	real, err := filepath.EvalSymlinks(src)
	if err != nil {
		return "", vault.Errorf("no file at %s", sourcePath)
	}
	real = fsutil.Resolve(real)
	inside := false
	for _, root := range roots {
		if fsutil.IsRelativeTo(real, root) {
			inside = true
			break
		}
	}
	if !inside {
		return "", vault.Errorf("source_path is outside the folders allowed by ENGRAM_ATTACH_ROOTS")
	}
	suffix := strings.ToLower(fsutil.Suffix(real))
	if !vault.AttachmentSuffixes[suffix] {
		label := suffix
		if label == "" {
			label = "no suffix"
		}
		return "", vault.Errorf("%s is not an attachment type; allowed: %s", label, vault.AllowedSuffixList())
	}
	raw := fsutil.Name(real)
	if name != nil && *name != "" {
		raw = *name
	}
	relName, err := vault.AttachmentName(raw)
	if err != nil {
		return "", err
	}
	if fsutil.Name(relName) != relName {
		return "", vault.Errorf("name must be a bare filename, not a path")
	}
	if fsutil.Suffix(relName) != suffix {
		return "", vault.Errorf("name must keep the source file's %s suffix", suffix)
	}
	beforeAttachOpen()
	data, err := vault.ReadRegularFileWithin(real, s.Config.MaxAttachmentBytes, roots)
	if err != nil {
		var ve *vault.Error
		if errors.As(err, &ve) && ve.Kind == vault.NotFound {
			return "", vault.Errorf("no file at %s", sourcePath)
		}
		return "", vault.Errorf("cannot attach %s: %v", fsutil.Name(real), err)
	}
	// Scan whatever decodes as text, whatever its suffix claims.
	if text, err := textutil.DecodeStrict(data); err == nil {
		if err := vault.CheckSecrets(text, nil); err != nil {
			return "", err
		}
	}
	size := len(data)

	attachDir := s.Config.AttachmentsDir
	rel := attachDir + "/" + relName
	var syncWarnings []string
	err = func() error {
		// Deferred, so a panic recovered further up cannot leave the vault locked.
		s.vaultLock.Lock()
		defer s.vaultLock.Unlock()
		if s.Sync.Enabled() {
			syncWarnings = append(syncWarnings, s.Sync.PullLocked("pre-attach").Warnings...)
		}
		target, err := s.Vault.Contained(s.Vault.Join(rel))
		if err != nil {
			return err
		}
		if fsutil.Exists(target) {
			return vault.Errorf("%s already exists; pass a different name", rel)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o777); err != nil {
			return err
		}
		if err := fsutil.AtomicWrite(target, data); err != nil {
			return err
		}
		if s.Sync.Enabled() {
			post := s.Sync.CommitAndPushLocked([]string{target}, "engram: attach "+rel)
			syncWarnings = append(syncWarnings, post.Warnings...)
		}
		return nil
	}()
	if err != nil {
		return "", err
	}
	result := fmt.Sprintf("attached %s (%dKB)\nembed it with: ![[%s]]", rel, size/1024, relName)
	return joinWarnings(result, syncWarnings), nil
}

// MemoryAudit reports orphans, the seedling queue, unresolved links, broken
// embeds, unreferenced attachments and recent changes.
func (s *Server) MemoryAudit() (string, error) {
	graph := s.Vault.BuildGraph()
	notes := s.Vault.IterNotes()
	stems := map[string]bool{}
	for _, p := range notes {
		stems[strings.ToLower(fsutil.Stem(p))] = true
	}
	notesDir := s.Config.NotesDir
	attachDir := s.Config.AttachmentsDir
	root := s.Vault.Root

	var orphans []string
	type seedling struct {
		n   int
		rel string
	}
	var seedlings []seedling
	for _, path := range notes {
		rel := s.Vault.Rel(path)
		if fsutil.PathParts(rel)[0] != notesDir {
			continue
		}
		meta, _ := vault.Frontmatter(s.Vault.NoteText(path))
		categories, _ := meta.Get("categories")
		up, _ := meta.Get("up")
		if len(graph.Out[path]) == 0 && !vault.Truthy(categories) && !vault.Truthy(up) {
			orphans = append(orphans, rel)
		}
		if tags, ok := meta.Get("tags"); ok {
			if list, ok := tags.([]any); ok {
				for _, t := range list {
					if t == "seedlings" {
						seedlings = append(seedlings, seedling{len(graph.Back[strings.ToLower(fsutil.Stem(path))]), rel})
						break
					}
				}
			}
		}
	}
	sort.Slice(seedlings, func(i, j int) bool {
		if seedlings[i].n != seedlings[j].n {
			return seedlings[i].n > seedlings[j].n
		}
		return seedlings[i].rel > seedlings[j].rel
	})

	attachments := s.Vault.AttachmentFiles()
	attachKeys := map[string]bool{}
	internalSkip := map[string]bool{".obsidian": true, ".git": true, ".trash": true}
	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if p == root {
			return nil
		}
		if d.IsDir() {
			if internalSkip[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if internalSkip[d.Name()] || !fsutil.IsFile(p) {
			return nil
		}
		rel := fsutil.Rel(root, p)
		first := fsutil.PathParts(rel)[0]
		attachKeys[strings.ToLower(d.Name())] = true
		attachKeys[strings.ToLower(fsutil.Stem(p))] = true
		attachKeys[strings.ToLower(rel)] = true
		attachKeys[strings.ToLower(fsutil.Rel(filepath.Join(root, first), p))] = true
		return nil
	})

	var unresolved []string
	for t, srcs := range graph.Back {
		if !stems[t] && !attachKeys[t] && !strings.HasPrefix(t, "http") && !strings.HasPrefix(t, "templates/") {
			unresolved = append(unresolved, fmt.Sprintf("%s <- %d note(s)", t, len(srcs)))
		}
	}
	sort.Strings(unresolved)

	embedded := map[string]map[string]bool{}
	for _, path := range notes {
		for _, target := range vault.Embeds(s.Vault.NoteText(path)) {
			key := strings.ToLower(target)
			if embedded[key] == nil {
				embedded[key] = map[string]bool{}
			}
			embedded[key][path] = true
		}
	}
	var broken []string
	for t, srcs := range embedded {
		if !attachKeys[t] && !stems[t] && !strings.HasPrefix(t, "@") {
			broken = append(broken, fmt.Sprintf("%s <- %d note(s)", t, len(srcs)))
		}
	}
	sort.Strings(broken)

	referenced := func(k string) bool { return embedded[k] != nil || graph.Back[k] != nil }
	var unreferenced []string
	for _, p := range attachments {
		keys := []string{
			strings.ToLower(fsutil.Name(p)),
			strings.ToLower(fsutil.Stem(p)),
			strings.ToLower(fsutil.Rel(root, p)),
			strings.ToLower(fsutil.Rel(filepath.Join(root, attachDir), p)),
		}
		used := false
		for _, k := range keys {
			if referenced(k) {
				used = true
				break
			}
		}
		if !used {
			unreferenced = append(unreferenced, fsutil.Rel(root, p))
		}
	}
	sort.Strings(unreferenced)

	type change struct {
		mtime time.Time
		path  string
	}
	cutoff := time.Now().Add(-7 * 24 * time.Hour)
	var recent []change
	for _, p := range notes {
		if st, err := os.Stat(p); err == nil && !st.ModTime().Before(cutoff) {
			recent = append(recent, change{st.ModTime(), p})
		}
	}
	sort.Slice(recent, func(i, j int) bool {
		if !recent[i].mtime.Equal(recent[j].mtime) {
			return recent[i].mtime.After(recent[j].mtime)
		}
		return recent[i].path > recent[j].path
	})

	orNone := func(lines []string, limit int) string {
		if limit > 0 && len(lines) > limit {
			lines = lines[:limit]
		}
		if len(lines) == 0 {
			return "none"
		}
		return strings.Join(lines, "\n")
	}
	seedLines := make([]string, len(seedlings))
	for i, sd := range seedlings {
		seedLines[i] = fmt.Sprintf("%d\t%s", sd.n, sd.rel)
	}
	var recentLines []string
	for i, c := range recent {
		if i == 15 {
			break
		}
		recentLines = append(recentLines, c.mtime.Format("2006-01-02")+"\t"+s.Vault.Rel(c.path))
	}
	parts := []string{
		"## Orphans (defects)",
		orNone(orphans, 0),
		"\n## Seedling gardening queue (backlinks, note)",
		orNone(seedLines, 0),
		fmt.Sprintf("\n## Unresolved link targets (%d)", len(unresolved)),
		orNone(unresolved, 40),
		fmt.Sprintf("\n## Broken embeds (defects) (%d)", len(broken)),
		orNone(broken, 40),
		fmt.Sprintf("\n## Unreferenced attachments (%d)", len(unreferenced)),
		orNone(unreferenced, 40),
		"\n## Changed in the last 7 days",
		orNone(recentLines, 0),
	}
	return strings.Join(parts, "\n"), nil
}

var wordRE = regexp.MustCompile(`[\p{L}\p{N}_]+`)

func words(v string) string {
	return strings.Join(wordRE.FindAllString(vault.Casefold(v), -1), " ")
}

// MemoryContext assembles a context bundle for a task: exact and hybrid
// search merged by rank, one hop of expansion through wikilinks and
// backlinks, and deduplicated snippets.
func (s *Server) MemoryContext(query string, tokenBudget, maxNotes int) (string, error) {
	prefix := s.freshPrefix()
	type retrieval struct {
		hits []search.Hit
		err  error
	}
	results := make([]retrieval, len(contextModes))
	var wg sync.WaitGroup
	for i, mode := range contextModes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			hits, err := s.Search.Search(query, mode, maxNotes+2)
			results[i] = retrieval{hits, err}
		}()
	}
	wg.Wait()

	scored := map[string]float64{}
	var failures []string
	bestQuery := math.NaN()
	for i, mode := range contextModes {
		r := results[i]
		if r.err != nil {
			if !search.IsBackendError(r.err) {
				return "", r.err
			}
			failures = append(failures, r.err.Error())
			continue
		}
		seen := map[string]bool{}
		for rank, hit := range r.hits {
			resolved, err := s.Vault.Resolve(hit.Path)
			if err != nil {
				continue
			}
			if mode == "query" {
				if math.IsNaN(bestQuery) {
					bestQuery = 0
				}
				bestQuery = math.Max(bestQuery, hit.Score)
			}
			if !seen[resolved] {
				scored[resolved] += 1 / float64(60+rank+1)
				seen[resolved] = true
			}
		}
	}
	if len(failures) == len(contextModes) {
		return "", errors.New("retrieval unavailable; check memory_doctor: " + failures[0])
	}
	if len(failures) > 0 {
		prefix += "WARNING: retrieval degraded; one or more search modes failed\n"
	}

	queryWords := " " + words(query) + " "
	schemaName := fsutil.Name(s.Config.SchemaFile)
	anchors := 0
	allNotes := s.Vault.IterNotes()
	for _, path := range allNotes {
		if fsutil.Name(path) == schemaName {
			continue
		}
		meta, _ := vault.Frontmatter(s.Vault.NoteText(path))
		names := []any{fsutil.Stem(path)}
		if aliases, ok := meta.Get("aliases"); ok {
			if list, ok := aliases.([]any); ok {
				names = append(names, list...)
			}
		}
		strength := 0
		for _, n := range names {
			name, ok := n.(string)
			if !ok {
				continue
			}
			w := words(name)
			if count := len(strings.Fields(w)); count >= 2 && strings.Contains(queryWords, " "+w+" ") {
				strength = max(strength, count)
			}
		}
		if strength > 0 {
			anchors++
			scored[path] += 1 + float64(strength)/100
		}
	}

	type entry struct {
		path  string
		score float64
	}
	ranked := make([]entry, 0, len(scored))
	for p, sc := range scored {
		ranked = append(ranked, entry{p, sc})
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].score != ranked[j].score {
			return ranked[i].score > ranked[j].score
		}
		return ranked[i].path < ranked[j].path
	})
	var primary []string
	for i, e := range ranked {
		if i == maxNotes {
			break
		}
		primary = append(primary, e.path)
	}
	if len(primary) == 0 {
		return prefix + "no relevant notes; the vault does not cover this yet", nil
	}
	if s.Config.QmdRerank && anchors == 0 && !math.IsNaN(bestQuery) && bestQuery < WeakMatchScore {
		prefix += fmt.Sprintf("LOW CONFIDENCE: no note looks relevant; treat %s as not "+
			"covering this unless a snippet below clearly answers it.\n", s.Config.ServerName)
	}

	texts := map[string]string{}
	for _, p := range primary {
		texts[p] = s.Vault.NoteText(p)
	}
	graph := s.Vault.BuildGraph()
	byStem := map[string]string{}
	for _, p := range allNotes {
		byStem[strings.ToLower(fsutil.Stem(p))] = p
	}
	isPrimary := map[string]bool{}
	for _, p := range primary {
		isPrimary[p] = true
	}
	var linked []string
	for i, p := range primary {
		if i == 3 {
			break
		}
		var neighbors []string
		for _, t := range vault.Outlinks(texts[p]) {
			neighbors = append(neighbors, byStem[strings.ToLower(t)])
		}
		var backs []string
		for b := range graph.Back[strings.ToLower(fsutil.Stem(p))] {
			backs = append(backs, b)
		}
		sort.Strings(backs)
		neighbors = append(neighbors, backs...)
		for _, n := range neighbors {
			if n != "" && !isPrimary[n] && !containsStr(linked, n) && fsutil.Name(n) != schemaName {
				linked = append(linked, n)
			}
		}
	}
	if len(linked) > 4 {
		linked = linked[:4]
	}
	for _, p := range linked {
		texts[p] = s.Vault.NoteText(p)
	}

	selected := append(append([]string(nil), primary...), linked...)
	budget := max(tokenBudget, 500) * 4
	perNote := max(budget/len(selected), 400)
	var chunks []string
	if prefix != "" {
		chunks = append(chunks, textutil.RStrip(prefix))
	}
	for _, p := range selected {
		meta, body := vault.Frontmatter(texts[p])
		var bits []string
		if sc, ok := scored[p]; ok {
			bits = append(bits, fmt.Sprintf("score %.2f", sc))
		} else {
			bits = append(bits, "linked")
		}
		for _, k := range []string{"status", "confidence"} {
			if v, ok := meta.Get(k); ok && vault.Truthy(v) {
				bits = append(bits, k+"="+vault.Str(v))
			}
		}
		if st, err := os.Stat(p); err == nil {
			bits = append(bits, "changed "+st.ModTime().Format("2006-01-02"))
		}
		full := []rune(textutil.Strip(body))
		truncated := ""
		if len(full) > perNote {
			truncated = " [truncated; read with memory_get]"
			full = full[:perNote]
		}
		chunks = append(chunks, fmt.Sprintf("## %s (%s)\n%s%s", s.Vault.Rel(p), strings.Join(bits, ", "), string(full), truncated))
	}
	return strings.Join(chunks, "\n\n"), nil
}

// MemoryDoctor reports server, search backend, index and git sync health.
// With fix it refreshes the lexical index, starts an embedding pass and
// reconciles git sync.
func (s *Server) MemoryDoctor(fix bool) (string, error) {
	if fix && s.Config.ReadOnly {
		return "", vault.Errorf("server is running in read-only mode; fix=true is disabled")
	}
	mode := "read-write"
	if s.Config.ReadOnly {
		mode = "read-only"
	}
	code := s.StaleCodeWarning()
	if code == "" {
		code = "server code: current"
	}
	lines := []string{
		code,
		fmt.Sprintf("server: %s (mode=%s)", s.Config.ServerName, mode),
		fmt.Sprintf("vault: %s (notes=%s, daily=%s, attachments=%s)",
			s.Vault.Root, s.Config.NotesDir, s.Config.DailyDir, s.Config.AttachmentsDir),
	}
	lines = append(lines, s.Search.DoctorLines(fix)...)
	lines = append(lines, s.Sync.DoctorLines(fix)...)
	lines = append(lines, s.artifactDoctorLines()...)
	return strings.Join(lines, "\n"), nil
}
