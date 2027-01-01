// Package config loads and validates engram's settings from ENGRAM_*
// environment variables and command-line overrides.
package config

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/noaahh/engram/internal/fsutil"
	"github.com/noaahh/engram/internal/textutil"
)

// DefaultCryptIdentity is where encrypted sync looks for this machine's key.
const DefaultCryptIdentity = "~/.config/engram/age-identity.txt"

// CryptDirName is the encrypted repository's folder inside the vault.
const CryptDirName = ".engram-crypt"

// DefaultSkipDirs are the folders ignored when scanning notes.
var DefaultSkipDirs = []string{"Attachments", ".obsidian", ".git", ".trash"}

// Error is a missing or invalid setting.
type Error struct{ Msg string }

func (e *Error) Error() string { return e.Msg }

func errorf(format string, args ...any) error { return &Error{Msg: fmt.Sprintf(format, args...)} }

// Config holds every engram setting. Build one with Load, or with Defaults
// followed by Normalize.
type Config struct {
	Vault          string
	ServerName     string
	Instructions   string
	SchemaFile     string
	NotesDir       string
	DailyDir       string
	AttachmentsDir string
	SkipDirs       []string
	ReadOnly       bool

	QmdBin              string
	QmdIndex            string
	QmdCollection       string
	QmdEmbedModel       string
	QmdBackend          string // auto, http or cli
	QmdURL              string
	QmdPort             int
	QmdRerank           bool
	QmdRerankCandidates int
	QmdStartupTimeout   float64 // seconds
	QmdTimeout          float64 // seconds
	EmbedDebounce       float64 // seconds

	MCPTransport string // stdio or http
	MCPHost      string
	MCPPort      int
	AllowRemote  bool
	AuthToken    string

	GitSync         bool
	GitRemote       string
	GitBranch       string
	GitPullInterval float64 // seconds
	GitAuthorName   string
	GitAuthorEmail  string

	// CryptSync syncs through a remote that holds only ciphertext; see
	// docs/encrypted-sync.md. It uses GitRemote, GitBranch and
	// GitPullInterval and cannot be combined with GitSync.
	CryptSync     bool
	CryptIdentity string // this machine's age identity file
	CryptDir      string // the local encrypted repository, <vault>/.engram-crypt by default

	MaxNoteBytes       int
	MaxAttachmentBytes int
	// AttachRoots are the folders memory_attach may copy from; empty disables it.
	AttachRoots []string

	// ArtifactsDir holds published web pages, outside the vault; empty turns
	// artifacts off.
	ArtifactsDir     string
	ArtifactsHost    string
	ArtifactsPort    int
	ArtifactsURL     string // base URL people open, without a trailing slash
	ArtifactsBrowser string // Chromium that draws the gallery's previews; empty means none
}

// ArtifactsNotesDir is the vault folder for the notes that describe artifacts.
const ArtifactsNotesDir = "Artifacts"

// ArtifactsEnabled reports whether this server publishes and serves artifacts.
// A stdio server runs once per agent session, and those cannot share a port.
func (c *Config) ArtifactsEnabled() bool { return c.ArtifactsDir != "" && c.MCPTransport == "http" }

// Defaults returns a configuration with every default filled in except the vault.
func Defaults() Config {
	return Config{
		ServerName:          "engram",
		SchemaFile:          "AGENTS.md",
		NotesDir:            "Notes",
		DailyDir:            "Daily",
		AttachmentsDir:      "Attachments",
		SkipDirs:            append([]string(nil), DefaultSkipDirs...),
		QmdBin:              "qmd",
		QmdIndex:            "engram",
		QmdCollection:       "vault",
		QmdBackend:          "auto",
		QmdRerank:           true,
		QmdRerankCandidates: 15,
		QmdStartupTimeout:   15,
		QmdTimeout:          120,
		EmbedDebounce:       120,
		MCPTransport:        "stdio",
		MCPHost:             "127.0.0.1",
		MCPPort:             8766,
		GitRemote:           "origin",
		GitPullInterval:     300,
		CryptIdentity:       DefaultCryptIdentity,
		MaxNoteBytes:        512 * 1024,
		MaxAttachmentBytes:  4 * 1024 * 1024,
		ArtifactsHost:       "127.0.0.1",
		ArtifactsPort:       8768,
	}
}

// Normalize resolves the vault and attach roots to real paths, fills in the
// default instructions and always skips the attachments folder. It is
// idempotent.
func (c *Config) Normalize() {
	// Work on the real path so containment checks and git paths compare like
	// with like when the vault is reached through a symlink (/tmp on macOS).
	c.Vault = fsutil.Resolve(fsutil.ExpandUser(c.Vault))
	if c.CryptIdentity != "" {
		c.CryptIdentity = fsutil.ExpandUser(c.CryptIdentity)
	}
	if c.CryptDir == "" {
		c.CryptDir = filepath.Join(c.Vault, CryptDirName)
	} else {
		c.CryptDir = fsutil.Resolve(fsutil.ExpandUser(c.CryptDir))
	}
	roots := make([]string, 0, len(c.AttachRoots))
	for _, r := range c.AttachRoots {
		roots = append(roots, fsutil.Resolve(fsutil.ExpandUser(r)))
	}
	c.AttachRoots = roots
	if c.ArtifactsDir != "" {
		c.ArtifactsDir = fsutil.Resolve(fsutil.ExpandUser(c.ArtifactsDir))
		if c.ArtifactsURL == "" {
			c.ArtifactsURL = "http://" + net.JoinHostPort(strings.Trim(c.ArtifactsHost, "[]"), strconv.Itoa(c.ArtifactsPort))
		}
	}
	if c.Instructions == "" {
		c.Instructions = DefaultInstructions(c.ServerName, c.SchemaFile)
	}
	if !contains(c.SkipDirs, c.AttachmentsDir) {
		c.SkipDirs = append(c.SkipDirs, c.AttachmentsDir)
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// DefaultInstructions are neutral agent instructions whose first 512
// characters stand on their own.
func DefaultInstructions(serverName, schemaFile string) string {
	return serverName + " is a plain-markdown memory vault for durable knowledge across sessions. " +
		"Call memory_context before working on a named project, system, or decision. " +
		"Before writing, call memory_schema and follow the " + schemaFile + " it returns. " +
		"Mention briefly when you read from or write to " + serverName + ".\n\n" +
		"Reading: check memory by default when a task involves a named project, architecture, " +
		"convention, or past decision, without waiting to be asked. Read top hits in full with " +
		"memory_get, follow high-signal wikilinks, and stop once you have enough context. Skip " +
		"memory for generic technical questions with no project context.\n\n" +
		"Writing: when work uncovers durable knowledge (decisions with rationale, gotchas, " +
		"conventions, failure modes, debugging lessons), search for existing notes first and " +
		"update the canonical note to current truth (memory_edit for targeted changes, " +
		"memory_save with the sha256 from memory_get for full rewrites). Fix any warnings the " +
		"tools return, and log a short entry with memory_append_daily. Skip transient status " +
		"and obvious command output.\n\n" +
		"Maintenance: start from memory_audit. Writes update the search index automatically; " +
		"if search looks stale or unhealthy, run memory_doctor (with fix=true to reindex)."
}

// QmdEnv is the environment handed to qmd processes.
func (c *Config) QmdEnv() []string {
	env := os.Environ()
	if c.QmdEmbedModel != "" {
		env = append(env, "QMD_EMBED_MODEL="+c.QmdEmbedModel)
	}
	return env
}

// IsLoopbackHost reports whether host refers strictly to a loopback interface.
func IsLoopbackHost(host string) bool {
	normalized := strings.ToLower(textutil.Strip(host))
	if normalized == "localhost" {
		return true
	}
	if strings.HasPrefix(normalized, "[") && strings.HasSuffix(normalized, "]") {
		normalized = normalized[1 : len(normalized)-1]
	}
	addr, err := netip.ParseAddr(normalized)
	if err != nil {
		return false
	}
	return addr.Unmap().IsLoopback()
}

// ValidateHTTPBind enforces explicit opt-in and bearer auth for non-loopback binds.
func (c *Config) ValidateHTTPBind() error {
	if IsLoopbackHost(c.MCPHost) {
		return nil
	}
	if !c.AllowRemote {
		return errorf("refusing to bind HTTP server to non-loopback host %s; "+
			"set ENGRAM_ALLOW_REMOTE=1 and ENGRAM_AUTH_TOKEN to serve remotely", textutil.Repr(c.MCPHost))
	}
	if c.AuthToken == "" {
		return errorf("refusing to bind HTTP server to non-loopback host %s without "+
			"ENGRAM_AUTH_TOKEN; a bearer token is required for remote access", textutil.Repr(c.MCPHost))
	}
	return nil
}

// Overrides are command-line values that take precedence over the environment.
type Overrides struct {
	Vault     *string
	Transport *string
	Host      *string
	Port      *int
	ReadOnly  *bool
}

// Load builds and validates a Config from env (KEY=VALUE pairs looked up by
// the getenv function) and overrides.
func Load(getenv func(string) (string, bool), ov Overrides) (*Config, error) {
	get := func(key string) string {
		v, _ := getenv(key)
		return v
	}
	c := Defaults()

	rawVault := textutil.Strip(get("ENGRAM_VAULT"))
	if ov.Vault != nil {
		rawVault = *ov.Vault
	}
	if rawVault == "" {
		return nil, errorf("ENGRAM_VAULT is required; set it to the path of your markdown vault " +
			"(or run `engram init <dir>` to create one)")
	}
	c.Vault = rawVault

	c.ServerName = orDefault(get("ENGRAM_SERVER_NAME"), "engram")
	c.SchemaFile = orDefault(get("ENGRAM_SCHEMA_FILE"), "AGENTS.md")
	if filepath.IsAbs(c.SchemaFile) || hasDotDot(c.SchemaFile) {
		return nil, errorf("ENGRAM_SCHEMA_FILE must be a vault-relative path, got %s", textutil.Repr(c.SchemaFile))
	}

	var err error
	if c.NotesDir, err = parseDirName(getenv, "ENGRAM_NOTES_DIR", "Notes"); err != nil {
		return nil, err
	}
	if c.DailyDir, err = parseDirName(getenv, "ENGRAM_DAILY_DIR", "Daily"); err != nil {
		return nil, err
	}
	if c.AttachmentsDir, err = parseDirName(getenv, "ENGRAM_ATTACHMENTS_DIR", "Attachments"); err != nil {
		return nil, err
	}

	if raw, ok := getenv("ENGRAM_SKIP_DIRS"); ok && textutil.Strip(raw) != "" {
		c.SkipDirs = nil
		for _, part := range strings.Split(raw, ",") {
			if p := textutil.Strip(part); p != "" && !contains(c.SkipDirs, p) {
				c.SkipDirs = append(c.SkipDirs, p)
			}
		}
	}
	if !contains(c.SkipDirs, c.AttachmentsDir) {
		c.SkipDirs = append(c.SkipDirs, c.AttachmentsDir)
	}

	instructions := textutil.Strip(get("ENGRAM_INSTRUCTIONS"))
	instructionsFile := textutil.Strip(get("ENGRAM_INSTRUCTIONS_FILE"))
	if instructions == "" && instructionsFile != "" {
		path := fsutil.ExpandUser(instructionsFile)
		if st, err := os.Stat(path); err != nil || !st.Mode().IsRegular() {
			return nil, errorf("ENGRAM_INSTRUCTIONS_FILE not found: %s", path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, errorf("ENGRAM_INSTRUCTIONS_FILE not readable: %s", path)
		}
		instructions = textutil.Strip(string(data))
	}
	if instructions == "" {
		instructions = DefaultInstructions(c.ServerName, c.SchemaFile)
	}
	c.Instructions = instructions

	backend := strings.ToLower(textutil.Strip(orDefault(get("ENGRAM_QMD_BACKEND"), "auto")))
	if backend == "" {
		backend = "auto"
	}
	if backend != "auto" && backend != "http" && backend != "cli" {
		return nil, errorf("ENGRAM_QMD_BACKEND must be auto, http, or cli, got %s", textutil.Repr(backend))
	}
	c.QmdBackend = backend

	transport := ""
	if ov.Transport != nil {
		transport = *ov.Transport
	} else {
		transport = strings.ToLower(textutil.Strip(get("ENGRAM_MCP_TRANSPORT")))
		if transport == "" {
			transport = "stdio"
		}
	}
	if transport != "stdio" && transport != "http" {
		return nil, errorf("ENGRAM_MCP_TRANSPORT must be stdio or http, got %s", textutil.Repr(transport))
	}
	c.MCPTransport = transport

	if ov.Host != nil {
		c.MCPHost = *ov.Host
	} else {
		c.MCPHost = orDefault(get("ENGRAM_MCP_HOST"), "127.0.0.1")
	}
	if ov.Port != nil {
		c.MCPPort = *ov.Port
	} else if c.MCPPort, err = parseInt(getenv, "ENGRAM_MCP_PORT", 8766, 1); err != nil {
		return nil, err
	}
	if ov.ReadOnly != nil {
		c.ReadOnly = *ov.ReadOnly
	} else if c.ReadOnly, err = parseBool(getenv, "ENGRAM_READ_ONLY", false); err != nil {
		return nil, err
	}

	c.QmdBin = orDefault(get("ENGRAM_QMD_BIN"), "qmd")
	c.QmdIndex = orDefault(get("ENGRAM_QMD_INDEX"), "engram")
	c.QmdCollection = orDefault(get("ENGRAM_QMD_COLLECTION"), "vault")
	c.QmdEmbedModel = textutil.Strip(get("ENGRAM_QMD_EMBED_MODEL"))
	c.QmdURL = textutil.Strip(get("ENGRAM_QMD_URL"))
	if c.QmdPort, err = parseInt(getenv, "ENGRAM_QMD_PORT", 0, 0); err != nil {
		return nil, err
	}
	if c.QmdRerank, err = parseBool(getenv, "ENGRAM_QMD_RERANK", true); err != nil {
		return nil, err
	}
	if c.QmdRerankCandidates, err = parseInt(getenv, "ENGRAM_QMD_RERANK_CANDIDATES", 15, 1); err != nil {
		return nil, err
	}
	if c.QmdStartupTimeout, err = parseFloat(getenv, "ENGRAM_QMD_STARTUP_TIMEOUT", 15, 0.1); err != nil {
		return nil, err
	}
	if c.QmdTimeout, err = parseFloat(getenv, "ENGRAM_QMD_TIMEOUT", 120, 1); err != nil {
		return nil, err
	}
	if c.EmbedDebounce, err = parseFloat(getenv, "ENGRAM_EMBED_DEBOUNCE", 120, 0); err != nil {
		return nil, err
	}
	if c.AllowRemote, err = parseBool(getenv, "ENGRAM_ALLOW_REMOTE", false); err != nil {
		return nil, err
	}
	c.AuthToken = textutil.Strip(get("ENGRAM_AUTH_TOKEN"))
	if c.GitSync, err = parseBool(getenv, "ENGRAM_GIT_SYNC", false); err != nil {
		return nil, err
	}
	c.GitRemote = orDefault(get("ENGRAM_GIT_REMOTE"), "origin")
	c.GitBranch = textutil.Strip(get("ENGRAM_GIT_BRANCH"))
	if c.GitPullInterval, err = parseFloat(getenv, "ENGRAM_GIT_PULL_INTERVAL", 300, 0); err != nil {
		return nil, err
	}
	c.GitAuthorName = textutil.Strip(get("ENGRAM_GIT_AUTHOR_NAME"))
	c.GitAuthorEmail = textutil.Strip(get("ENGRAM_GIT_AUTHOR_EMAIL"))
	if c.CryptSync, err = parseBool(getenv, "ENGRAM_CRYPT_SYNC", false); err != nil {
		return nil, err
	}
	if c.CryptSync && c.GitSync {
		return nil, errorf("ENGRAM_CRYPT_SYNC and ENGRAM_GIT_SYNC cannot both be set; encrypted sync replaces git sync")
	}
	c.CryptIdentity = orDefault(get("ENGRAM_CRYPT_IDENTITY"), DefaultCryptIdentity)
	c.CryptDir = textutil.Strip(get("ENGRAM_CRYPT_DIR"))
	if c.MaxNoteBytes, err = parseInt(getenv, "ENGRAM_MAX_NOTE_BYTES", 512*1024, 1024); err != nil {
		return nil, err
	}
	if c.MaxAttachmentBytes, err = parseInt(getenv, "ENGRAM_MAX_ATTACHMENT_BYTES", 4*1024*1024, 1024); err != nil {
		return nil, err
	}
	if c.AttachRoots, err = parseAttachRoots(get("ENGRAM_ATTACH_ROOTS")); err != nil {
		return nil, err
	}
	c.ArtifactsDir = textutil.Strip(get("ENGRAM_ARTIFACTS_DIR"))
	c.ArtifactsHost = orDefault(get("ENGRAM_ARTIFACTS_HOST"), c.ArtifactsHost)
	if c.ArtifactsPort, err = parseInt(getenv, "ENGRAM_ARTIFACTS_PORT", c.ArtifactsPort, 1); err != nil {
		return nil, err
	}
	c.ArtifactsURL = strings.TrimSuffix(textutil.Strip(get("ENGRAM_ARTIFACTS_URL")), "/")
	c.ArtifactsBrowser = fsutil.ExpandUser(textutil.Strip(get("ENGRAM_ARTIFACTS_BROWSER")))
	if c.ArtifactsDir != "" {
		if err := c.validateArtifacts(); err != nil {
			return nil, err
		}
	}
	c.Normalize()
	if c.CryptSync {
		if err := c.ValidateCryptDir(); err != nil {
			return nil, err
		}
	}
	return &c, nil
}

// ValidateCryptDir keeps the encrypted repository out of what sync scans:
// inside the vault it must sit under a folder whose name starts with a dot.
// Load checks it only when encrypted sync is on, so a stray setting cannot
// break plain git sync; `engram crypt` checks it before every command.
func (c *Config) ValidateCryptDir() error {
	if !fsutil.IsRelativeTo(c.CryptDir, c.Vault) {
		return nil
	}
	if c.CryptDir == c.Vault {
		return errorf("ENGRAM_CRYPT_DIR must not be the vault itself")
	}
	for _, part := range fsutil.PathParts(fsutil.Rel(c.Vault, c.CryptDir)) {
		if strings.HasPrefix(part, ".") {
			return nil
		}
	}
	return errorf("ENGRAM_CRYPT_DIR inside the vault must be under a folder starting with a dot, got %s", textutil.Repr(c.CryptDir))
}

// validateArtifacts checks the artifact settings as given, before Normalize
// fills in the URL.
func (c *Config) validateArtifacts() error {
	dir := fsutil.ExpandUser(c.ArtifactsDir)
	if !filepath.IsAbs(dir) {
		return errorf("ENGRAM_ARTIFACTS_DIR must be an absolute path, got %s", textutil.Repr(c.ArtifactsDir))
	}
	dir, vault := fsutil.Resolve(dir), fsutil.Resolve(fsutil.ExpandUser(c.Vault))
	if fsutil.IsRelativeTo(dir, vault) || fsutil.IsRelativeTo(vault, dir) {
		return errorf("ENGRAM_ARTIFACTS_DIR must be outside the vault, so that pages do not sync with the notes")
	}
	// Without case, as the vault compares them.
	if slices.ContainsFunc(c.SkipDirs, func(d string) bool { return strings.EqualFold(d, ArtifactsNotesDir) }) {
		return errorf("ENGRAM_SKIP_DIRS must not hold %s while ENGRAM_ARTIFACTS_DIR is set; the notes about artifacts go there", ArtifactsNotesDir)
	}
	if c.ArtifactsURL != "" {
		u, err := url.Parse(c.ArtifactsURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
			c.ArtifactsURL != u.Scheme+"://"+u.Host || !validPort(u) {
			return errorf("ENGRAM_ARTIFACTS_URL must be like https://host or http://host:port, got %s", textutil.Repr(c.ArtifactsURL))
		}
	}
	if !IsLoopbackHost(c.ArtifactsHost) && (!c.AllowRemote || c.ArtifactsURL == "") {
		return errorf("refusing to serve artifacts on non-loopback host %s; the pages have no login, so this needs "+
			"ENGRAM_ALLOW_REMOTE=1 and ENGRAM_ARTIFACTS_URL", textutil.Repr(c.ArtifactsHost))
	}
	return nil
}

func validPort(u *url.URL) bool {
	if u.Port() == "" {
		return !strings.HasSuffix(u.Host, ":")
	}
	n, err := strconv.Atoi(u.Port())
	return err == nil && n >= 1 && n <= 65535
}

// FromEnviron adapts os.LookupEnv for Load.
func FromEnviron(key string) (string, bool) { return os.LookupEnv(key) }

// FromMap adapts a map for Load, mostly for tests.
func FromMap(m map[string]string) func(string) (string, bool) {
	return func(key string) (string, bool) {
		v, ok := m[key]
		return v, ok
	}
}

func orDefault(raw, def string) string {
	if v := textutil.Strip(raw); v != "" {
		return v
	}
	return def
}

func hasDotDot(p string) bool {
	for _, part := range strings.Split(p, "/") {
		if part == ".." {
			return true
		}
	}
	return false
}

func parseBool(getenv func(string) (string, bool), name string, def bool) (bool, error) {
	raw, ok := getenv(name)
	if !ok || textutil.Strip(raw) == "" {
		return def, nil
	}
	switch strings.ToLower(textutil.Strip(raw)) {
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	}
	return false, errorf("invalid boolean value: %s", textutil.Repr(raw))
}

func parseInt(getenv func(string) (string, bool), name string, def, minimum int) (int, error) {
	raw, ok := getenv(name)
	if !ok || textutil.Strip(raw) == "" {
		return def, nil
	}
	s := strings.ReplaceAll(textutil.Strip(raw), "_", "")
	value, err := strconv.Atoi(s)
	if err != nil || strings.HasPrefix(s, "_") {
		return 0, errorf("%s must be an integer, got %s", name, textutil.Repr(raw))
	}
	if value < minimum {
		return 0, errorf("%s must be >= %d, got %d", name, minimum, value)
	}
	return value, nil
}

func parseFloat(getenv func(string) (string, bool), name string, def, minimum float64) (float64, error) {
	raw, ok := getenv(name)
	if !ok || textutil.Strip(raw) == "" {
		return def, nil
	}
	value, err := strconv.ParseFloat(textutil.Strip(raw), 64)
	if err != nil {
		return 0, errorf("%s must be a number, got %s", name, textutil.Repr(raw))
	}
	if value < minimum {
		return 0, errorf("%s must be >= %s, got %s", name, textutil.FloatRepr(minimum), textutil.FloatRepr(value))
	}
	return value, nil
}

func parseDirName(getenv func(string) (string, bool), name, def string) (string, error) {
	raw, _ := getenv(name)
	value := strings.Trim(textutil.Strip(raw), "/")
	if value == "" {
		return def, nil
	}
	parts := fsutil.PathParts(value)
	if filepath.IsAbs(value) || len(parts) != 1 || parts[0] == ".." {
		return "", errorf("%s must be a single folder name inside the vault, got %s", name, textutil.Repr(raw))
	}
	return value, nil
}

func parseAttachRoots(raw string) ([]string, error) {
	var roots []string
	for _, part := range strings.Split(raw, ",") {
		p := textutil.Strip(part)
		if p == "" {
			continue
		}
		path := fsutil.ExpandUser(p)
		if !filepath.IsAbs(path) {
			return nil, errorf("ENGRAM_ATTACH_ROOTS entries must be absolute paths, got %s", textutil.Repr(p))
		}
		if st, err := os.Stat(path); err != nil || !st.IsDir() {
			return nil, errorf("ENGRAM_ATTACH_ROOTS entry is not a directory: %s", path)
		}
		roots = append(roots, fsutil.Resolve(path))
	}
	return roots, nil
}
