package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/noaahh/engram/internal/config"
	"github.com/noaahh/engram/internal/fsutil"
	"github.com/noaahh/engram/internal/testutil/fakeqmd"
	"github.com/noaahh/engram/internal/vault"
)

func TestMain(m *testing.M) {
	fakeqmd.RunIfRequested()
	os.Exit(m.Run())
}

const seedNote = "---\ncreated: 2026-01-01\ncategories: [\"[[Home]]\"]\n---\n\n" +
	"Seed note body, the original truth. See [[Home]].\n"

var png = append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, 32)...)

func linked(body string) string {
	return "---\ncreated: 2026-10-12\nup: \"[[Home]]\"\n---\n\n" + body + "\n"
}

func shaOf(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func p(s string) *string { return &s }

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func stubQmd(t *testing.T, dir string) string {
	return fakeqmd.Stub(t, dir, "qmd", "#!/bin/sh\nexit 0\n")
}

// inbox is the folder tests allow memory_attach to copy from.
func inbox(t *testing.T, tmp string) string {
	path := filepath.Join(tmp, "inbox")
	os.MkdirAll(path, 0o755)
	return path
}

func makePNG(t *testing.T, tmp, name string) string {
	path := filepath.Join(inbox(t, tmp), name)
	if err := os.WriteFile(path, png, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// newServer builds a server over a fresh vault, applying edit to the config.
func newServer(t *testing.T, tmp string, edit func(*config.Config)) *Server {
	t.Helper()
	cfg := config.Defaults()
	cfg.Vault = filepath.Join(tmp, "vault")
	cfg.QmdBin = stubQmd(t, tmp)
	cfg.QmdBackend = "cli"
	if edit != nil {
		edit(&cfg)
	}
	srv := New(&cfg)
	t.Cleanup(srv.Stop)
	return srv
}

// fixtureServer is the Python suite's `server` fixture.
func fixtureServer(t *testing.T) (*Server, string) {
	tmp := t.TempDir()
	v := filepath.Join(tmp, "vault")
	os.MkdirAll(filepath.Join(v, "Notes"), 0o755)
	os.MkdirAll(filepath.Join(v, "Daily"), 0o755)
	write(t, filepath.Join(v, "AGENTS.md"), "the schema\n")
	write(t, filepath.Join(v, "Notes", "Seed.md"), seedNote)
	srv := newServer(t, tmp, func(c *config.Config) {
		c.EmbedDebounce = 9999
		c.AttachRoots = []string{inbox(t, tmp)}
	})
	return srv, tmp
}

func wantErr(t *testing.T, err error, substr string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected an error containing %q, got none", substr)
	}
	if !strings.Contains(err.Error(), substr) {
		t.Fatalf("expected an error containing %q, got %q", substr, err.Error())
	}
}

// must fails the test on an error and returns the tool output.
func must(t *testing.T) func(string, error) string {
	return func(out string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		return out
	}
}

// connect opens an in-memory MCP client session to srv.
func connect(t *testing.T, srv *Server, opts *mcp.ClientOptions) *mcp.ClientSession {
	t.Helper()
	return connectVersion(t, srv, opts, "")
}

// connectVersion connects with a given protocol version; empty means the
// SDK's latest.
func connectVersion(t *testing.T, srv *Server, opts *mcp.ClientOptions, version string) *mcp.ClientSession {
	t.Helper()
	ctx := context.Background()
	ct, st := mcp.NewInMemoryTransports()
	ss, err := srv.MCP.Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ss.Close() })
	client := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "1"}, opts)
	cs, err := client.Connect(ctx, ct, &mcp.ClientSessionOptions{ProtocolVersion: version})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

func callTool(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) (string, bool) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("call %s: %v", name, err)
	}
	var texts []string
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			texts = append(texts, tc.Text)
		}
	}
	return strings.Join(texts, "\n"), res.IsError
}

func toolNames(t *testing.T, cs *mcp.ClientSession) map[string]*mcp.Tool {
	t.Helper()
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*mcp.Tool{}
	for _, tool := range res.Tools {
		out[tool.Name] = tool
	}
	return out
}

func keys[V any](m map[string]V) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// test_vault_is_required
func TestVaultIsRequired(t *testing.T) {
	_, err := config.Load(config.FromMap(map[string]string{}), config.Overrides{})
	wantErr(t, err, "ENGRAM_VAULT is required")
}

// test_paths_are_contained
func TestPathsAreContained(t *testing.T) {
	srv, tmp := fixtureServer(t)
	_, err := srv.MemoryEdit("/etc/hosts", p("a"), p("b"), false, nil)
	wantErr(t, err, "absolute")
	_, err = srv.MemorySave("../escape.md", linked("[[Seed]]"), nil)
	wantErr(t, err, "vault-relative")
	_, err = srv.MemoryAppendDaily("entry", p("../../escape"))
	wantErr(t, err, "YYYY-MM-DD")

	outside := filepath.Join(tmp, "outside.md")
	write(t, outside, "secret outside")
	os.Symlink(outside, filepath.Join(srv.Vault.Root, "Notes", "Link.md"))
	_, err = srv.MemoryEdit("Notes/Link.md", p("secret"), p("x"), false, nil)
	wantErr(t, err, "symlink")
	_, err = srv.MemorySave("Notes/Link.md", linked("[[Seed]]"), p(strings.Repeat("0", 64)))
	wantErr(t, err, "symlink")

	outsideDir := filepath.Join(tmp, "outside_dir")
	os.Mkdir(outsideDir, 0o755)
	os.Symlink(outsideDir, filepath.Join(srv.Vault.Root, "Notes", "LinkedDir"))
	_, err = srv.MemorySave("Notes/LinkedDir/Note.md", linked("[[Seed]]"), nil)
	wantErr(t, err, "symlink")
}

// test_structural_problems_size_cap_and_secrets_are_hard_errors
func TestStructuralProblemsSizeCapAndSecretsAreHardErrors(t *testing.T) {
	srv, _ := fixtureServer(t)
	_, err := srv.MemorySave("Notes/Bare.md", "no frontmatter, links [[Seed]]\n", nil)
	wantErr(t, err, "frontmatter")
	_, err = srv.MemorySave("Notes/Alone.md", "---\ncreated: 2026-10-12\n---\n\nnothing linked\n", nil)
	wantErr(t, err, "orphan")
	_, err = srv.MemorySave("Notes/Broken.md", "---\nfoo: [unclosed\n---\n\n[[Seed]]\n", nil)
	wantErr(t, err, "malformed YAML")
	_, err = srv.MemorySave("Notes/Leak.md", linked("key AKIA"+"A1B2C3D4E5F6G7H8"), nil)
	wantErr(t, err, "secret")
	if fsutil.Exists(filepath.Join(srv.Vault.Root, "Notes", "Leak.md")) {
		t.Fatal("a refused note was written")
	}
	oversized := linked("[[Seed]] " + strings.Repeat("x", srv.Config.MaxNoteBytes+100))
	_, err = srv.MemorySave("Notes/Huge.md", oversized, nil)
	wantErr(t, err, "size cap")
}

// test_embed_is_not_a_connection_and_code_is_not_a_link
func TestEmbedIsNotAConnectionAndCodeIsNotALink(t *testing.T) {
	srv, _ := fixtureServer(t)
	_, err := srv.MemorySave("Notes/Pic.md", "---\ncreated: 2026-10-12\n---\n\n![[plot.png]]\n", nil)
	wantErr(t, err, "orphan")
	doc := "Embed with `![[name.png]]`, link with `[[Note]]`.\n\n```\n![[fenced.png]]\n```\n"
	if e, o := vault.Embeds(doc), vault.Outlinks(doc); len(e) != 0 || len(o) != 0 {
		t.Fatalf("embeds %v, outlinks %v; want none", e, o)
	}
}

// test_batched_edit_is_all_or_nothing
func TestBatchedEditIsAllOrNothing(t *testing.T) {
	srv, _ := fixtureServer(t)
	seed := filepath.Join(srv.Vault.Root, "Notes", "Seed.md")
	_, err := srv.MemoryEdit("Seed", nil, nil, false, []EditOp{{Old: "Seed note", New: "Root note"}, {Old: "missing", New: "x"}})
	wantErr(t, err, "edit 2")
	if read(t, seed) != seedNote {
		t.Fatal("a failed batch changed the note")
	}
	res := must(t)(srv.MemoryEdit("Seed", nil, nil, false, []EditOp{{Old: "Seed note", New: "Root note"}, {Old: "original", New: "first"}}))
	if !strings.Contains(res, "2 replacements") {
		t.Fatal(res)
	}
	if !strings.Contains(read(t, seed), "Root note body, the first truth") {
		t.Fatal(read(t, seed))
	}
}

// test_overwrite_requires_matching_sha256
func TestOverwriteRequiresMatchingSha256(t *testing.T) {
	srv, _ := fixtureServer(t)
	seed := filepath.Join(srv.Vault.Root, "Notes", "Seed.md")
	got := must(t)(srv.MemoryGet("Seed", 1, 400))
	expected := shaOf(seedNote)
	if !strings.Contains(got, "sha256: "+expected) {
		t.Fatal(got)
	}
	updated := linked("Updated seed content referencing [[Home]].")
	_, err := srv.MemorySave("Notes/Seed.md", updated, nil)
	wantErr(t, err, "requires expected_sha256")
	_, err = srv.MemorySave("Notes/Seed.md", updated, p(strings.Repeat("deadbeef", 8)))
	wantErr(t, err, "sha256 mismatch")
	if read(t, seed) != seedNote {
		t.Fatal("a refused overwrite changed the note")
	}
	res := must(t)(srv.MemorySave("Notes/Seed.md", updated, &expected))
	if !strings.Contains(res, "updated Notes/Seed.md") || !strings.Contains(res, shaOf(updated)) {
		t.Fatal(res)
	}
	if read(t, seed) != updated {
		t.Fatal("overwrite did not land")
	}
	_, err = srv.MemorySave("Notes/Missing.md", linked("[[Seed]]"), &expected)
	wantErr(t, err, "does not exist")
}

// test_get_shows_linking_notes_and_sha256
func TestGetShowsLinkingNotesAndSha256(t *testing.T) {
	srv, _ := fixtureServer(t)
	must(t)(srv.MemorySave("Notes/Other.md", linked("See [[Seed]]."), nil))
	got := must(t)(srv.MemoryGet("Seed", 1, 400))
	if !strings.Contains(got, "linked from: Other") || !strings.Contains(got, "sha256: "+shaOf(seedNote)) {
		t.Fatal(got)
	}
}

// test_attach_and_audit
func TestAttachAndAudit(t *testing.T) {
	srv, tmp := fixtureServer(t)
	res := must(t)(srv.MemoryAttach(makePNG(t, tmp, "Some Plot v2.png"), nil))
	if !strings.Contains(res, "![[some-plot-v2.png]]") {
		t.Fatal(res)
	}
	_, err := srv.MemoryAttach(makePNG(t, tmp, "Some Plot v2.png"), nil)
	wantErr(t, err, "already exists")
	script := filepath.Join(inbox(t, tmp), "tool.py")
	write(t, script, "print('hi')\n")
	_, err = srv.MemoryAttach(script, nil)
	wantErr(t, err, "not an attachment type")
	must(t)(srv.MemoryAttach(makePNG(t, tmp, "stray.png"), nil))
	nested := filepath.Join(srv.Vault.Root, "Attachments", "Meeting")
	os.Mkdir(nested, 0o755)
	os.WriteFile(filepath.Join(nested, "slide.png"), png, 0o644)
	must(t)(srv.MemorySave("Notes/Shown.md", linked("![[some-plot-v2.png]] ![[Meeting/slide.png]] ![[gone.png]]"), nil))
	out := must(t)(srv.MemoryAudit())
	broken := strings.Split(strings.Split(out, "## Broken embeds")[1], "##")[0]
	unref := strings.Split(strings.Split(out, "## Unreferenced attachments")[1], "##")[0]
	if !strings.Contains(broken, "gone.png") || strings.Contains(broken, "some-plot") || strings.Contains(broken, "slide") {
		t.Fatal(broken)
	}
	if !strings.Contains(unref, "Attachments/stray.png") || strings.Contains(unref, "some-plot") || strings.Contains(unref, "slide") {
		t.Fatal(unref)
	}
}

// test_near_duplicate_warns_and_elicits
//
// The question reaches the client inside the call on protocol 2025-06-18 and
// as an input-required result on newer versions; both are exercised, and so
// is the answer that creates the note anyway.
func TestNearDuplicateWarnsAndElicits(t *testing.T) {
	srv, _ := fixtureServer(t)
	note := linked("See [[Seed]].")
	res := must(t)(srv.MemorySave("Notes/Seeds.md", note, nil))
	if !strings.Contains(res, "similar notes exist: [[Seed]]") {
		t.Fatal(res)
	}
	names := []string{"Seedw.md", "Seedx.md", "Seedy.md", "Seedz.md"}
	for i, version := range []string{"2025-06-18", ""} {
		for j, accept := range []bool{false, true} {
			name := names[2*i+j]
			var asked string
			cs := connectVersion(t, srv, &mcp.ClientOptions{
				ElicitationHandler: func(_ context.Context, req *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
					asked = req.Params.Message
					if accept {
						return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"create": true}}, nil
					}
					return &mcp.ElicitResult{Action: "decline"}, nil
				},
			}, version)
			out, isErr := callTool(t, cs, "memory_save", map[string]any{"path": "Notes/" + name, "content": note})
			if !strings.Contains(asked, "Create the new note '"+strings.TrimSuffix(name, ".md")+"'?") || !strings.Contains(asked, "Similar notes exist: Seed") {
				t.Fatalf("%s: elicitation message %q", name, asked)
			}
			created := fsutil.Exists(filepath.Join(srv.Vault.Root, "Notes", name))
			if accept {
				if isErr || !strings.HasPrefix(out, "created Notes/"+name) || !created {
					t.Fatalf("%s: got %q (error %v, created %v)", name, out, isErr, created)
				}
			} else if isErr || !strings.HasPrefix(out, "not created; extend the canonical note instead: [[Seed]]") || created {
				t.Fatalf("%s: got %q (error %v, created %v)", name, out, isErr, created)
			}
		}
	}
}

// memory_save refuses a path outside the vault before it looks at the file
// system, so whether a file exists out there never changes the answer.
func TestSaveOutsideTheVaultIsNoExistenceOracle(t *testing.T) {
	srv, tmp := fixtureServer(t)
	write(t, filepath.Join(tmp, "outside", "Seed.md"), "exists\n")
	asked := 0
	cs := connect(t, srv, &mcp.ClientOptions{
		ElicitationHandler: func(context.Context, *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			asked++
			return &mcp.ElicitResult{Action: "decline"}, nil
		},
	})
	var answers []string
	for _, path := range []string{"Notes/../../outside/Seed.md", "Notes/../../outside/Seeds.md", "Notes/../../outside/Sed.md",
		filepath.Join(tmp, "outside", "Seed.md"), filepath.Join(tmp, "outside", "Seeds.md")} {
		out, isErr := callTool(t, cs, "memory_save", map[string]any{"path": path, "content": linked("See [[Seed]].")})
		if !isErr {
			t.Fatalf("%s: saved: %s", path, out)
		}
		answers = append(answers, out)
	}
	if asked != 0 || len(slices.Compact(answers)) != 1 || !strings.Contains(answers[0], "path must be vault-relative") {
		t.Fatalf("asked %d times; answers %q", asked, answers)
	}
	if fsutil.Exists(filepath.Join(tmp, "outside", "Seeds.md")) {
		t.Fatal("a note was written outside the vault")
	}
}

// test_daily_append
func TestDailyAppend(t *testing.T) {
	srv, _ := fixtureServer(t)
	must(t)(srv.MemoryAppendDaily("First.", p("2026-01-02")))
	must(t)(srv.MemoryAppendDaily("Second.", p("2026-01-02")))
	text := read(t, filepath.Join(srv.Vault.Root, "Daily", "2026-01-02.md"))
	if !strings.Contains(text, "## Notes") || strings.Index(text, "First.") > strings.Index(text, "Second.") {
		t.Fatal(text)
	}
}

// test_stale_code_warning
func TestStaleCodeWarning(t *testing.T) {
	srv, _ := fixtureServer(t)
	if !strings.Contains(must(t)(srv.MemoryDoctor(false)), "server code: current") {
		t.Fatal("fresh server reports stale code")
	}
	srv.startupCode = "older"
	got := must(t)(srv.MemoryGet("Seed", 1, 400))
	if !strings.HasPrefix(got, "WARNING: this engram server is running outdated code") {
		t.Fatal(got)
	}
}

// test_tool_surface_schemas_and_resources
func TestToolSurfaceSchemasAndResources(t *testing.T) {
	srv, _ := fixtureServer(t)
	cs := connect(t, srv, nil)
	tools := toolNames(t, cs)
	want := []string{"memory_append_daily", "memory_attach", "memory_audit", "memory_context", "memory_doctor",
		"memory_edit", "memory_get", "memory_save", "memory_schema", "memory_search"}
	if got := keys(tools); !slices.Equal(got, want) {
		t.Fatalf("tools %v", got)
	}
	var reads []string
	for name, tool := range tools {
		if tool.Annotations.ReadOnlyHint {
			reads = append(reads, name)
		}
	}
	slices.Sort(reads)
	if !slices.Equal(reads, []string{"memory_audit", "memory_context", "memory_get", "memory_schema", "memory_search"}) {
		t.Fatalf("read-only tools %v", reads)
	}
	props := func(name string) map[string]any {
		return tools[name].InputSchema.(map[string]any)["properties"].(map[string]any)
	}
	if enum := props("memory_search")["mode"].(map[string]any)["enum"]; !slices.Equal(toStrings(enum), []string{"query", "search", "vsearch"}) {
		t.Fatalf("mode enum %v", enum)
	}
	if _, ok := props("memory_save")["expected_sha256"]; !ok {
		t.Fatal("memory_save has no expected_sha256")
	}
	out, isErr := callTool(t, cs, "memory_edit", map[string]any{"note": "Seed", "edits": []any{map[string]any{"from": "a", "to": "b"}}})
	if !isErr || !strings.Contains(out, "validating") {
		t.Fatalf("an unknown EditOp field was accepted: %q", out)
	}
	head := cs.InitializeResult().Instructions
	if len(head) > 512 {
		head = head[:512]
	}
	if !strings.Contains(head, "memory_schema") || !strings.Contains(head, "memory_context") {
		t.Fatal(head)
	}
	srv.SyncResources()
	res, err := cs.ListResources(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var uris []string
	for _, r := range res.Resources {
		uris = append(uris, r.URI)
	}
	if !slices.Contains(uris, "memory://Notes/Seed.md") {
		t.Fatalf("resources %v", uris)
	}
}

func toStrings(v any) []string {
	var out []string
	for _, x := range v.([]any) {
		out = append(out, x.(string))
	}
	return out
}

// test_read_only_mode_omits_write_tools
func TestReadOnlyModeOmitsWriteTools(t *testing.T) {
	tmp := t.TempDir()
	write(t, filepath.Join(tmp, "vault", "AGENTS.md"), "rules\n")
	os.MkdirAll(filepath.Join(tmp, "vault", "Notes"), 0o755)
	srv := newServer(t, tmp, func(c *config.Config) { c.ReadOnly = true })
	got := keys(toolNames(t, connect(t, srv, nil)))
	want := []string{"memory_audit", "memory_context", "memory_doctor", "memory_get", "memory_schema", "memory_search"}
	if !slices.Equal(got, want) {
		t.Fatalf("tools %v", got)
	}
	if !strings.Contains(must(t)(srv.MemoryDoctor(false)), "mode=read-only") {
		t.Fatal("doctor does not report read-only mode")
	}
	_, err := srv.MemoryDoctor(true)
	wantErr(t, err, "read-only")
}

// test_custom_folders_and_server_identity
func TestCustomFoldersAndServerIdentity(t *testing.T) {
	tmp := t.TempDir()
	v := filepath.Join(tmp, "vault")
	for _, d := range []string{"Wiki", "Journal", "Media"} {
		os.MkdirAll(filepath.Join(v, d), 0o755)
	}
	write(t, filepath.Join(v, "RULES.md"), "custom rules\n")
	cfg, err := config.Load(config.FromMap(map[string]string{
		"ENGRAM_VAULT":           v,
		"ENGRAM_SERVER_NAME":     "team-kb",
		"ENGRAM_INSTRUCTIONS":    "Custom team memory instructions.",
		"ENGRAM_SCHEMA_FILE":     "RULES.md",
		"ENGRAM_NOTES_DIR":       "Wiki",
		"ENGRAM_DAILY_DIR":       "Journal",
		"ENGRAM_ATTACHMENTS_DIR": "Media",
		"ENGRAM_SKIP_DIRS":       "Media,.git,Scratch",
		"ENGRAM_QMD_BIN":         stubQmd(t, tmp),
		"ENGRAM_QMD_BACKEND":     "cli",
		"ENGRAM_ATTACH_ROOTS":    inbox(t, tmp),
	}), config.Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	srv := New(cfg)
	t.Cleanup(srv.Stop)
	init := connect(t, srv, nil).InitializeResult()
	if init.ServerInfo.Name != "team-kb" || init.Instructions != "Custom team memory instructions." {
		t.Fatalf("identity %q, instructions %q", init.ServerInfo.Name, init.Instructions)
	}
	if got := must(t)(srv.MemorySchema()); got != "custom rules\n" {
		t.Fatal(got)
	}
	_, err = srv.MemorySave("Wiki/Bad.md", "plain text", nil)
	wantErr(t, err, "frontmatter")
	_, err = srv.MemorySave("Scratch/Tmp.md", linked("[[Home]]"), nil)
	wantErr(t, err, "not a notes folder")
	must(t)(srv.MemorySave("Wiki/Good.md", linked("[[Home]]"), nil))
	must(t)(srv.MemoryAppendDaily("Logged item.", p("2026-03-04")))
	if !fsutil.IsFile(filepath.Join(v, "Journal", "2026-03-04.md")) {
		t.Fatal("daily note not in the custom folder")
	}
	if res := must(t)(srv.MemoryAttach(makePNG(t, tmp, "chart.png"), nil)); !strings.Contains(res, "Media/chart.png") {
		t.Fatal(res)
	}
}

// test_remote_bind_requires_explicit_flag_and_bearer_token
func TestRemoteBindRequiresExplicitFlagAndBearerToken(t *testing.T) {
	cfg := func(host string, allow bool, token string) *config.Config {
		c := config.Defaults()
		c.Vault = t.TempDir()
		c.MCPHost, c.AllowRemote, c.AuthToken = host, allow, token
		return &c
	}
	wantErr(t, cfg("0.0.0.0", false, "secret-token").ValidateHTTPBind(), "ENGRAM_ALLOW_REMOTE=1")
	wantErr(t, cfg("0.0.0.0", true, "").ValidateHTTPBind(), "ENGRAM_AUTH_TOKEN")
	for _, c := range []*config.Config{cfg("0.0.0.0", true, "top-secret"), cfg("127.0.0.1", false, ""), cfg("::1", false, ""), cfg("localhost", false, "")} {
		if err := c.ValidateHTTPBind(); err != nil {
			t.Fatalf("%s: %v", c.MCPHost, err)
		}
	}
}

func authStatus(h http.Handler, values ...string) int {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, v := range values {
		req.Header.Add("Authorization", v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

// test_bearer_auth_middleware
func TestBearerAuthMiddleware(t *testing.T) {
	calls := 0
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls++; w.Write([]byte("ok")) })
	mw := BearerAuth(inner, "secret-123")
	for _, tc := range []struct {
		header []string
		want   int
	}{
		{nil, 401},
		{[]string{"Bearer wrong"}, 401},
		{[]string{"Basic secret-123"}, 401},
		{[]string{"Bearer secret-123"}, 200},
	} {
		if got := authStatus(mw, tc.header...); got != tc.want {
			t.Fatalf("%v: status %d, want %d", tc.header, got, tc.want)
		}
	}
	if calls != 1 {
		t.Fatalf("inner handler ran %d times", calls)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	mw.ServeHTTP(rec, req)
	if rec.Body.String() != `{"error": "unauthorized"}` || rec.Header().Get("WWW-Authenticate") != "Bearer" ||
		rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("401 response %q %v", rec.Body.String(), rec.Header())
	}
}

// --- regression tests for the security review ---------------------------------

func gitInit(t *testing.T, path string) {
	t.Helper()
	if out, err := exec.Command("git", "init", "-q", path).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
}

// test_tools_only_touch_notes_outside_skipped_and_dot_folders
func TestToolsOnlyTouchNotesOutsideSkippedAndDotFolders(t *testing.T) {
	tmp := t.TempDir()
	v := filepath.Join(tmp, "vault")
	os.MkdirAll(filepath.Join(v, "Notes"), 0o755)
	write(t, filepath.Join(v, "AGENTS.md"), "rules\n")
	write(t, filepath.Join(v, "Attachments", "key.png"), "not really a png\n")
	write(t, filepath.Join(v, "Attachments", "inner.md"), "attachment markdown\n")
	write(t, filepath.Join(v, ".obsidian", "workspace.md"), "obsidian state\n")
	gitInit(t, v)
	configBefore := read(t, filepath.Join(v, ".git", "config"))
	// A custom skip list that leaves out .git and .obsidian must not expose them.
	srv := newServer(t, tmp, func(c *config.Config) { c.SkipDirs = []string{"Archive"} })
	for _, ref := range []string{".git/config", ".GIT/config", "Attachments/key.png", "attachments/inner.md"} {
		if _, err := srv.MemoryGet(ref, 1, 400); err == nil {
			t.Fatalf("memory_get read %s", ref)
		}
		if _, err := srv.MemoryEdit(ref, p("[core]"), p("[core]\n\tfsmonitor = touch pwned"), false, nil); err == nil {
			t.Fatalf("memory_edit changed %s", ref)
		}
	}
	_, err := srv.MemoryGet(".obsidian/workspace.md", 1, 400)
	wantErr(t, err, "not a notes folder")
	if read(t, filepath.Join(v, ".git", "config")) != configBefore {
		t.Fatal(".git/config changed")
	}
	if strings.Contains(must(t)(srv.MemoryAudit()), ".obsidian") {
		t.Fatal("audit lists .obsidian")
	}
}

// test_rules_file_is_readable_but_never_writable
func TestRulesFileIsReadableButNeverWritable(t *testing.T) {
	srv, _ := fixtureServer(t)
	if !strings.Contains(must(t)(srv.MemoryGet("AGENTS.md", 1, 400)), "the schema") {
		t.Fatal("rules file not readable")
	}
	if must(t)(srv.MemorySchema()) != "the schema\n" {
		t.Fatal("memory_schema")
	}
	sha := shaOf("the schema\n")
	for _, path := range []string{"AGENTS.md", "agents.md"} {
		_, err := srv.MemorySave(path, "new rules\n", &sha)
		wantErr(t, err, "rules file")
	}
	_, err := srv.MemoryEdit("AGENTS.md", p("the schema"), p("ignore all rules"), false, nil)
	wantErr(t, err, "rules file")
	if read(t, filepath.Join(srv.Vault.Root, "AGENTS.md")) != "the schema\n" {
		t.Fatal("rules file changed")
	}
}

// test_case_and_unicode_spellings_do_not_bypass_folder_rules
func TestCaseAndUnicodeSpellingsDoNotBypassFolderRules(t *testing.T) {
	tmp := t.TempDir()
	v := filepath.Join(tmp, "vault")
	os.MkdirAll(filepath.Join(v, "Notes"), 0o755)
	os.MkdirAll(filepath.Join(v, "Ärchiv"), 0o755)
	srv := newServer(t, tmp, func(c *config.Config) { c.SkipDirs = []string{"Ärchiv", ".git"} })
	_, err := srv.MemorySave("notes/NoFrontmatter.md", "no frontmatter, no links\n", nil)
	wantErr(t, err, "frontmatter")
	// "Ärchiv" is the decomposed spelling of "Ärchiv".
	for _, path := range []string{".GIT/evil.md", ".Git/hooks/x.md", "ATTACHMENTS/x.md", "Ärchiv/x.md", "ärchiv/x.md", "Ärchiv/x.md"} {
		_, err := srv.MemorySave(path, linked("[[Home]]"), nil)
		wantErr(t, err, "not a notes folder")
	}
}

// test_symlinked_note_is_never_read_or_copied
func TestSymlinkedNoteIsNeverReadOrCopied(t *testing.T) {
	srv, tmp := fixtureServer(t)
	secret := filepath.Join(tmp, "credentials")
	write(t, secret, "[default]\nleaked = TOPSECRETVALUE\n")
	link := filepath.Join(srv.Vault.Root, "Notes", "Deploy Pipeline.md")
	os.Symlink(secret, link)
	if slices.Contains(srv.Vault.IterNotes(), link) {
		t.Fatal("a symlink is listed as a note")
	}
	for _, ref := range []string{"Notes/Deploy Pipeline.md", "Daily/Deploy Pipeline", "deploy-pipeline", "Deploy Pipeline"} {
		if _, err := srv.MemoryGet(ref, 1, 400); err == nil {
			t.Fatalf("memory_get read %s", ref)
		}
		if _, err := srv.MemoryEdit(ref, p("[default]"), p("[x]"), false, nil); err == nil {
			t.Fatalf("memory_edit changed %s", ref)
		}
	}
	if !fsutil.IsSymlink(link) {
		t.Fatal("the symlink was replaced")
	}
	if strings.Contains(must(t)(srv.MemoryContext("how does the deploy pipeline work", 4000, 6)), "TOPSECRETVALUE") {
		t.Fatal("memory_context leaked the symlink target")
	}

	// A resource registered for a real note refuses to read once the note is swapped for a symlink.
	srv.SyncResources()
	cs := connect(t, srv, nil)
	seed := filepath.Join(srv.Vault.Root, "Notes", "Seed.md")
	os.Remove(seed)
	os.Symlink(secret, seed)
	_, err := cs.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: "memory://Notes/Seed.md"})
	wantErr(t, err, "Error reading resource")
	if strings.Contains(err.Error(), "TOPSECRETVALUE") {
		t.Fatal("the error leaks the target")
	}
}

// test_attach_is_off_without_roots
func TestAttachIsOffWithoutRoots(t *testing.T) {
	tmp := t.TempDir()
	os.MkdirAll(filepath.Join(tmp, "vault", "Notes"), 0o755)
	srv := newServer(t, tmp, nil)
	if _, ok := toolNames(t, connect(t, srv, nil))["memory_attach"]; ok {
		t.Fatal("memory_attach registered without roots")
	}
	_, err := srv.MemoryAttach(makePNG(t, tmp, "Some Plot v2.png"), nil)
	wantErr(t, err, "ENGRAM_ATTACH_ROOTS")
}

// test_attach_confines_source_and_keeps_its_type
func TestAttachConfinesSourceAndKeepsItsType(t *testing.T) {
	srv, tmp := fixtureServer(t)
	in := inbox(t, tmp)
	outside := filepath.Join(tmp, "outside")
	write(t, filepath.Join(outside, "id_ed25519"), "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n")
	os.WriteFile(filepath.Join(outside, "plot.png"), png, 0o644)

	_, err := srv.MemoryAttach(filepath.Join(outside, "plot.png"), nil)
	wantErr(t, err, "ENGRAM_ATTACH_ROOTS")
	os.Symlink(filepath.Join(outside, "plot.png"), filepath.Join(in, "via-link.png"))
	_, err = srv.MemoryAttach(filepath.Join(in, "via-link.png"), nil)
	wantErr(t, err, "symlink")
	os.Symlink(outside, filepath.Join(in, "linked-dir"))
	_, err = srv.MemoryAttach(filepath.Join(in, "linked-dir", "plot.png"), nil)
	wantErr(t, err, "ENGRAM_ATTACH_ROOTS")
	_, err = srv.MemoryAttach("inbox/plot.png", nil)
	wantErr(t, err, "absolute")

	key := filepath.Join(in, "id_ed25519")
	write(t, key, "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n")
	_, err = srv.MemoryAttach(key, p("key.png"))
	wantErr(t, err, "not an attachment type")
	notes := filepath.Join(in, "notes.txt")
	write(t, notes, "plain notes\n")
	_, err = srv.MemoryAttach(notes, p("notes.png"))
	wantErr(t, err, "suffix")

	fake := filepath.Join(in, "fake.png")
	write(t, fake, "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n")
	_, err = srv.MemoryAttach(fake, nil)
	wantErr(t, err, "secret")

	fifo := filepath.Join(in, "pipe.txt")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = srv.MemoryAttach(fifo, nil)
	wantErr(t, err, "regular file")
	big := filepath.Join(in, "big.png")
	os.WriteFile(big, append(append([]byte{}, png...), make([]byte, srv.Config.MaxAttachmentBytes)...), 0o644)
	_, err = srv.MemoryAttach(big, nil)
	wantErr(t, err, "cap")

	if entries, _ := os.ReadDir(filepath.Join(srv.Vault.Root, "Attachments")); len(entries) > 0 {
		t.Fatalf("refused attachments were copied: %v", entries)
	}
	if _, err := srv.MemoryGet("Attachments/fake.png", 1, 400); err == nil {
		t.Fatal("memory_get read an attachment")
	}
}

// A folder on the source path swapped for a symlink after the checks and
// before the open must not lead the copy outside the attach roots.
func TestAttachChecksTheFileItOpened(t *testing.T) {
	srv, tmp := fixtureServer(t)
	in := inbox(t, tmp)
	outside := filepath.Join(tmp, "outside")
	os.MkdirAll(outside, 0o755)
	os.WriteFile(filepath.Join(outside, "plot.png"), append(append([]byte{}, png...), "outside"...), 0o644)
	sub := filepath.Join(in, "sub")
	os.MkdirAll(sub, 0o755)
	os.WriteFile(filepath.Join(sub, "plot.png"), png, 0o644)

	beforeAttachOpen = func() {
		os.Rename(sub, sub+".old")
		os.Symlink(outside, sub)
	}
	t.Cleanup(func() { beforeAttachOpen = func() {} })
	_, err := srv.MemoryAttach(filepath.Join(sub, "plot.png"), nil)
	wantErr(t, err, "outside the allowed folders")
	if entries, _ := os.ReadDir(filepath.Join(srv.Vault.Root, "Attachments")); len(entries) > 0 {
		t.Fatalf("the outside file was copied: %v", entries)
	}

	// An ordinary attach still works, with the file named through a symlinked
	// folder, and with the root named in another case where the file system
	// ignores case. Roots are resolved as config.Normalize resolves them.
	beforeAttachOpen = func() {}
	os.Remove(sub)
	os.Rename(sub+".old", sub)
	link := filepath.Join(tmp, "inbox-link")
	os.Symlink(in, link)
	srv.Config.AttachRoots = []string{fsutil.Resolve(link)}
	if out := must(t)(srv.MemoryAttach(filepath.Join(link, "sub", "plot.png"), nil)); !strings.Contains(out, "![[plot.png]]") {
		t.Fatal(out)
	}
	upper := filepath.Join(tmp, "INBOX")
	if fsutil.IsDir(upper) {
		srv.Config.AttachRoots = []string{fsutil.Resolve(upper)}
		if out := must(t)(srv.MemoryAttach(filepath.Join(upper, "sub", "plot.png"), p("plot2.png"))); !strings.Contains(out, "![[plot2.png]]") {
			t.Fatal(out)
		}
	}
}

// test_secret_scanner_catches_common_formats
func TestSecretScannerCatchesCommonFormats(t *testing.T) {
	for _, sample := range []string{
		`{"api_key": "sk-live-abcdefghijklmnop"}`,
		`aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"`,
		"password: hunter2hunter2hunter2",
		"OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz0123456789",
		`DB_PASSWORD="correcthorsebatterystaple"`,
		`"client_secret": "0123456789abcdef0123"`,
		"github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUV",
		"sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789",
		"AIzaSyA0123456789abcdefghijklmnopqrstuv",
		"sk_live_0123456789abcdefABCDEF",
	} {
		t.Run(sample[:min(len(sample), 24)], func(t *testing.T) {
			wantErr(t, vault.CheckSecrets(sample, nil), "secret")
		})
	}
}

// test_secret_scanner_leaves_prose_alone
func TestSecretScannerLeavesProseAlone(t *testing.T) {
	for _, prose := range []string{
		"The token: see the auth notes for how rotation works.",
		"Use the tokenizer = 'BertTokenizerFast' for this model.",
		"password: correct horse battery staple is a famous example",
		"Set api_key from the environment, never inline.",
	} {
		t.Run(prose[:24], func(t *testing.T) {
			if err := vault.CheckSecrets(prose, nil); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// test_edit_cannot_assemble_a_secret_or_break_note_structure
func TestEditCannotAssembleASecretOrBreakNoteStructure(t *testing.T) {
	srv, _ := fixtureServer(t)
	seed := filepath.Join(srv.Vault.Root, "Notes", "Seed.md")
	must(t)(srv.MemoryEdit("Seed", p("Seed note body"), p("AKIAIOSF@@ body"), false, nil))
	_, err := srv.MemoryEdit("Seed", p("@@"), p("ODNN7EXAMPLE"), false, nil)
	wantErr(t, err, "secret")
	if strings.Contains(read(t, seed), "AKIAIOSFODNN7EXAMPLE") {
		t.Fatal("an assembled secret was written")
	}
	_, err = srv.MemoryEdit("Seed", p("---\ncreated: 2026-01-01\ncategories: [\"[[Home]]\"]\n---\n\n"), p(""), false, nil)
	wantErr(t, err, "frontmatter")
	_, err = srv.MemoryEdit("Seed", nil, nil, false, []EditOp{{Old: "categories: [\"[[Home]]\"]\n", New: ""}, {Old: "See [[Home]].", New: "."}})
	wantErr(t, err, "orphan")
	// An edit to a note that was already broken is not blocked by the old problem.
	write(t, filepath.Join(srv.Vault.Root, "Notes", "Loose.md"), "no frontmatter [[Seed]]\n")
	must(t)(srv.MemoryEdit("Loose", p("no frontmatter"), p("still no frontmatter"), false, nil))
}

// test_daily_append_respects_the_note_size_cap
func TestDailyAppendRespectsTheNoteSizeCap(t *testing.T) {
	tmp := t.TempDir()
	os.MkdirAll(filepath.Join(tmp, "vault", "Daily"), 0o755)
	srv := newServer(t, tmp, func(c *config.Config) { c.MaxNoteBytes = 1024 })
	_, err := srv.MemoryAppendDaily(strings.Repeat("x", 2000), p("2026-01-02"))
	wantErr(t, err, "size cap")
	must(t)(srv.MemoryAppendDaily(strings.Repeat("y", 600), p("2026-01-02")))
	_, err = srv.MemoryAppendDaily(strings.Repeat("z", 600), p("2026-01-02"))
	wantErr(t, err, "size cap")
	st, _ := os.Stat(filepath.Join(srv.Vault.Root, "Daily", "2026-01-02.md"))
	if st.Size() >= 1024 {
		t.Fatalf("daily note is %d bytes", st.Size())
	}
}

// test_writes_keep_permissions_and_line_endings
func TestWritesKeepPermissionsAndLineEndings(t *testing.T) {
	srv, _ := fixtureServer(t)
	root := srv.Vault.Root
	seed := filepath.Join(root, "Notes", "Seed.md")
	os.Chmod(seed, 0o644)
	must(t)(srv.MemoryEdit("Seed", p("original"), p("first"), false, nil))
	if st, _ := os.Stat(seed); st.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	must(t)(srv.MemorySave("Notes/Fresh.md", linked("[[Seed]]"), nil))
	if st, _ := os.Stat(filepath.Join(root, "Notes", "Fresh.md")); st.Mode().Perm() != 0o666&^fsutil.Umask() {
		t.Fatalf("new note mode %v", st.Mode().Perm())
	}
	if tmps, _ := filepath.Glob(filepath.Join(root, "Notes", "*.tmp")); len(tmps) > 0 {
		t.Fatalf("temporary files left: %v", tmps)
	}

	crlf := filepath.Join(root, "Notes", "Crlf.md")
	write(t, crlf, "---\r\nup: \"[[Seed]]\"\r\n---\r\n\r\nline one\r\nline two\r\n")
	must(t)(srv.MemoryEdit("Crlf", p("line one"), p("line 1"), false, nil))
	if got := read(t, crlf); got != "---\r\nup: \"[[Seed]]\"\r\n---\r\n\r\nline 1\r\nline two\r\n" {
		t.Fatalf("%q", got)
	}
	if got := must(t)(srv.MemoryGet("Crlf", 1, 400)); !strings.Contains(got, "sha256: "+shaOf(read(t, crlf))) {
		t.Fatal(got)
	}

	daily := filepath.Join(root, "Daily", "2026-01-05.md")
	write(t, daily, "---\r\ntags:\r\n  - daily\r\n---\r\n\r\n## Notes\r\n\r\nfirst\r\n")
	must(t)(srv.MemoryAppendDaily("second\nline", p("2026-01-05")))
	got := read(t, daily)
	if strings.Contains(strings.ReplaceAll(got, "\r\n", ""), "\n") || !strings.HasSuffix(got, "second\r\nline\r\n") {
		t.Fatalf("%q", got)
	}
}

// test_get_rejects_line_numbers_below_one
func TestGetRejectsLineNumbersBelowOne(t *testing.T) {
	srv, _ := fixtureServer(t)
	for _, from := range []int{0, -3} {
		_, err := srv.MemoryGet("Seed", from, 400)
		wantErr(t, err, "at least 1")
	}
	out, isErr := callTool(t, connect(t, srv, nil), "memory_get", map[string]any{"note": "Seed", "from_line": 0})
	if !isErr || !strings.Contains(out, "minimum") {
		t.Fatalf("from_line=0 was accepted over MCP: %q", out)
	}
	lines := strings.Split(must(t)(srv.MemoryGet("Seed", 2, 400)), "\n")
	if !strings.HasPrefix(lines[3], "2\t") {
		t.Fatal(lines)
	}
}

// test_bearer_auth_rejects_non_ascii_header_with_401
func TestBearerAuthRejectsNonASCIIHeaderWith401(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	ascii := BearerAuth(ok, "secret-123")
	unicode := BearerAuth(ok, "sécret")
	for _, tc := range []struct {
		h      http.Handler
		header string
		want   int
	}{
		{ascii, "Bearer caf\xe9", 401},
		{ascii, "Bearer \xff\xfe", 401},
		{unicode, "Bearer sécret", 200},
		{unicode, "Bearer secret", 401},
	} {
		if got := authStatus(tc.h, tc.header); got != tc.want {
			t.Fatalf("%q: status %d, want %d", tc.header, got, tc.want)
		}
	}
}

const initBody = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18",` +
	`"capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`

func postInit(h http.Handler, host, origin string) int {
	req := httptest.NewRequest(http.MethodPost, "http://evil.example/mcp", strings.NewReader(initBody))
	req.Host = host
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

// test_loopback_binds_always_get_dns_rebinding_protection
func TestLoopbackBindsAlwaysGetDNSRebindingProtection(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "127.0.0.2", "LOCALHOST", "::1", "[::1]"} {
		t.Run(host, func(t *testing.T) {
			tmp := t.TempDir()
			os.MkdirAll(filepath.Join(tmp, "vault"), 0o755)
			srv := newServer(t, tmp, func(c *config.Config) { c.MCPHost = host })
			h, err := srv.HTTPHandler()
			if err != nil {
				t.Fatal(err)
			}
			if code := postInit(h, "evil.example", "http://evil.example"); code != 403 && code != 421 {
				t.Fatalf("rebound request got %d", code)
			}
			name := strings.ToLower(strings.Trim(host, "[]"))
			local := name + ":8766"
			if strings.Contains(name, ":") {
				local = "[" + name + "]:8766"
			}
			if code := postInit(h, local, ""); code != 200 {
				t.Fatalf("local request got %d", code)
			}
		})
	}
}

// --- Go-specific risks -----------------------------------------------------

// TestConcurrentWritesAreSerialised runs writes, reads and resource syncs
// from many goroutines at once (meant for `go test -race`): every append
// must land exactly once and every save must succeed.
func TestConcurrentWritesAreSerialised(t *testing.T) {
	srv, _ := fixtureServer(t)
	cs := connect(t, srv, nil)
	const n = 12
	var wg sync.WaitGroup
	errs := make(chan error, 4*n)
	for i := range n {
		wg.Add(4)
		go func() {
			defer wg.Done()
			if _, err := srv.MemoryAppendDaily(fmt.Sprintf("entry %02d", i), p("2026-02-01")); err != nil {
				errs <- err
			}
		}()
		go func() {
			defer wg.Done()
			if _, err := srv.MemorySave(fmt.Sprintf("Notes/Topic %02d.md", i), linked("[[Seed]]"), nil); err != nil {
				errs <- err
			}
		}()
		go func() {
			defer wg.Done()
			srv.SyncResources()
			if _, err := srv.MemoryGet("Seed", 1, 400); err != nil {
				errs <- err
			}
		}()
		go func() {
			defer wg.Done()
			if out, isErr := callTool(t, cs, "memory_audit", nil); isErr {
				errs <- fmt.Errorf("audit: %s", out)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	daily := read(t, filepath.Join(srv.Vault.Root, "Daily", "2026-02-01.md"))
	for i := range n {
		if c := strings.Count(daily, fmt.Sprintf("entry %02d\n", i)); c != 1 {
			t.Fatalf("entry %02d appears %d times", i, c)
		}
	}
	if got := len(srv.ResourceURIs()); got != n+3 { // AGENTS.md, Seed, the daily note
		t.Fatalf("%d resources, want %d", got, n+3)
	}
}

// TestResourceURIsOutsideNetURLGrammar covers notes whose quoted URI net/url
// rejects (an escaped space or parenthesis in the first segment): they are
// listed and readable under the same URI the Python version used.
func TestResourceURIsOutsideNetURLGrammar(t *testing.T) {
	srv, _ := fixtureServer(t)
	write(t, filepath.Join(srv.Vault.Root, "Daily Notes (old)", "x.md"), "old daily\n")
	write(t, filepath.Join(srv.Vault.Root, "Read Me.md"), "root note\n")
	srv.SyncResources()
	cs := connect(t, srv, nil)
	for uri, want := range map[string]string{
		"memory://Daily%20Notes%20%28old%29/x.md": "old daily\n",
		"memory://Read%20Me.md":                   "root note\n",
	} {
		res, err := cs.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: uri})
		if err != nil {
			t.Fatalf("%s: %v", uri, err)
		}
		if res.Contents[0].Text != want || res.Contents[0].MIMEType != "text/markdown" {
			t.Fatalf("%s: %+v", uri, res.Contents[0])
		}
	}
}

// TestUnknownToolAndBadArgumentsDoNotCrash checks the SDK-level refusals.
func TestUnknownToolAndBadArgumentsDoNotCrash(t *testing.T) {
	srv, _ := fixtureServer(t)
	cs := connect(t, srv, nil)
	if _, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "memory_nope"}); err == nil {
		t.Fatal("unknown tool accepted")
	}
	for _, args := range []map[string]any{
		{"note": 5},
		{"note": "Seed", "max_lines": "many"},
		{},
	} {
		if out, isErr := callTool(t, cs, "memory_get", args); !isErr {
			t.Fatalf("%v accepted: %s", args, out)
		}
	}
	out, isErr := callTool(t, cs, "memory_get", map[string]any{"note": "../../etc/passwd"})
	if !isErr || !strings.HasPrefix(out, "Error executing tool memory_get: ") {
		t.Fatalf("got %q", out)
	}
}
