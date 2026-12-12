package search_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/noaahh/engram/internal/config"
	"github.com/noaahh/engram/internal/search"
	"github.com/noaahh/engram/internal/server"
	"github.com/noaahh/engram/internal/testutil/fakeqmd"
	"github.com/noaahh/engram/internal/vaultsync"
)

func TestMain(m *testing.M) {
	fakeqmd.RunIfRequested()
	os.Exit(m.Run())
}

// fakeQmd is an external qmd MCP endpoint that records what it is asked.
type fakeQmd struct {
	sse  bool
	fail bool

	mu       sync.Mutex
	requests []map[string]any
}

var fakeResults = []any{
	map[string]any{"docid": "#abc123", "file": "vault/Notes/Alpha.md", "title": "Alpha", "score": 0.92,
		"context": nil, "line": 5, "snippet": "Alpha snippet"},
	map[string]any{"docid": "#def456", "file": "vault/Notes/Beta.md", "title": "Beta", "score": 0.65,
		"context": nil, "line": 5, "snippet": "Beta snippet"},
}

func (f *fakeQmd) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var req map[string]any
	json.Unmarshal(raw, &req)
	f.mu.Lock()
	f.requests = append(f.requests, req)
	f.mu.Unlock()
	if f.fail {
		w.WriteHeader(503)
		w.Write([]byte("unavailable"))
		return
	}
	rid := req["id"]
	unknown := map[string]any{"jsonrpc": "2.0", "id": rid, "error": map[string]any{"code": -32601, "message": "unknown"}}
	payload := unknown
	switch req["method"] {
	case "initialize":
		payload = map[string]any{"jsonrpc": "2.0", "id": rid, "result": map[string]any{
			"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{}},
			"serverInfo": map[string]any{"name": "fake-qmd", "version": "2.8.3"},
		}}
	case "tools/call":
		params, _ := req["params"].(map[string]any)
		switch params["name"] {
		case "status":
			payload = map[string]any{"jsonrpc": "2.0", "id": rid, "result": map[string]any{
				"content":           []any{map[string]any{"type": "text", "text": "ok"}},
				"structuredContent": map[string]any{"totalDocuments": 2, "needsEmbedding": 0, "hasVectorIndex": true},
			}}
		case "query":
			args, _ := params["arguments"].(map[string]any)
			limit := 5
			if l, ok := args["limit"].(float64); ok {
				limit = int(l)
			}
			payload = map[string]any{"jsonrpc": "2.0", "id": rid, "result": map[string]any{
				"content":           []any{map[string]any{"type": "text", "text": "ok"}},
				"structuredContent": map[string]any{"results": fakeResults[:min(limit, len(fakeResults))]},
			}}
		}
	}
	encoded, _ := json.Marshal(payload)
	if f.sse {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Write([]byte("event: message\ndata: " + string(encoded) + "\n\n"))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(encoded)
}

func (f *fakeQmd) queryArgs() []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []map[string]any
	for _, r := range f.requests {
		if r["method"] != "tools/call" {
			continue
		}
		params := r["params"].(map[string]any)
		if params["name"] == "query" {
			out = append(out, params["arguments"].(map[string]any))
		}
	}
	return out
}

func (f *fakeQmd) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

func write(t *testing.T, path, text string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o755)
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func makeVault(t *testing.T, tmp string) string {
	v := filepath.Join(tmp, "vault")
	write(t, filepath.Join(v, "AGENTS.md"), "schema\n")
	write(t, filepath.Join(v, "Notes", "Alpha.md"), "---\ncreated: 2026-01-01\nstatus: active\nconfidence: high\nup: \"[[Beta]]\"\n---\n\n"+
		"Alpha explains PostgreSQL indexing and references [[Beta]].\n")
	write(t, filepath.Join(v, "Notes", "Beta.md"), "---\ncreated: 2026-01-01\naliases: [\"Cache Layer\"]\nup: \"[[Alpha]]\"\n---\n\n"+
		"Beta covers caching and eviction.\n")
	return v
}

func newServer(t *testing.T, vault string, edit func(*config.Config)) *server.Server {
	t.Helper()
	cfg := config.Defaults()
	cfg.Vault = vault
	edit(&cfg)
	srv := server.New(&cfg)
	t.Cleanup(srv.Stop)
	return srv
}

func must(t *testing.T) func(string, error) string {
	return func(out string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		return out
	}
}

func contains(t *testing.T, haystack string, needles ...string) {
	t.Helper()
	for _, n := range needles {
		if !strings.Contains(haystack, n) {
			t.Fatalf("%q not in:\n%s", n, haystack)
		}
	}
}

// test_http_backend_modes_and_identical_cli_output
func TestHTTPBackendModesAndIdenticalCLIOutput(t *testing.T) {
	tmp := t.TempDir()
	vault := makeVault(t, tmp)
	state := &fakeQmd{sse: true}
	httpd := httptest.NewServer(state)
	defer httpd.Close()
	cli := fakeqmd.Stub(t, tmp, "qmd-cli", "#!/bin/sh\n"+
		"echo \"#abc123,0.92,qmd://vault/Notes/Alpha.md?index=engram\"\n"+
		"echo \"#def456,0.65,qmd://vault/Notes/Beta.md?index=engram\"\n")
	httpSrv := newServer(t, vault, func(c *config.Config) {
		c.QmdBin, c.QmdBackend, c.QmdURL, c.QmdRerank, c.QmdRerankCandidates = cli, "auto", httpd.URL+"/mcp", true, 12
	})
	cliSrv := newServer(t, vault, func(c *config.Config) {
		c.QmdBin, c.QmdBackend, c.QmdRerank, c.QmdRerankCandidates = cli, "cli", true, 12
	})
	httpOut := must(t)(httpSrv.MemorySearch("PostgreSQL", "query", 5))
	cliOut := must(t)(cliSrv.MemorySearch("PostgreSQL", "query", 5))
	if httpOut != cliOut {
		t.Fatalf("http %q != cli %q", httpOut, cliOut)
	}
	contains(t, httpOut, "0.92\tNotes/Alpha.md\t(#abc123)", "0.65\tNotes/Beta.md\t(#def456)")

	must(t)(httpSrv.MemorySearch("exact term", "search", 3))
	must(t)(httpSrv.MemorySearch("conceptual query", "vsearch", 4))
	args := state.queryArgs()
	enc := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	if args[0]["query"] != "PostgreSQL" || args[0]["rerank"] != true || args[0]["candidateLimit"] != 12.0 {
		t.Fatalf("query args %v", args[0])
	}
	if enc(args[1]["searches"]) != `[{"query":"exact term","type":"lex"}]` || args[1]["rerank"] != false {
		t.Fatalf("search args %v", args[1])
	}
	if enc(args[2]["searches"]) != `[{"query":"conceptual query","type":"vec"}]` || args[2]["rerank"] != false {
		t.Fatalf("vsearch args %v", args[2])
	}
	contains(t, must(t)(httpSrv.MemoryDoctor(false)), "active=http (external)", "healthy, docs=2, needs_embedding=0")
}

// test_http_fallback_to_cli_in_auto_mode_and_error_in_strict_http
func TestHTTPFallbackToCLIInAutoModeAndErrorInStrictHTTP(t *testing.T) {
	tmp := t.TempDir()
	vault := makeVault(t, tmp)
	httpd := httptest.NewServer(&fakeQmd{fail: true})
	defer httpd.Close()
	cli := fakeqmd.Stub(t, tmp, "qmd-cli", "#!/bin/sh\necho \"#abc123,0.88,qmd://vault/Notes/Alpha.md\"\n")
	auto := newServer(t, vault, func(c *config.Config) { c.QmdBin, c.QmdBackend, c.QmdURL = cli, "auto", httpd.URL+"/mcp" })
	strict := newServer(t, vault, func(c *config.Config) { c.QmdBin, c.QmdBackend, c.QmdURL = cli, "http", httpd.URL+"/mcp" })
	contains(t, must(t)(auto.MemorySearch("PostgreSQL", "query", 5)), "0.88\tNotes/Alpha.md\t(#abc123)")
	contains(t, must(t)(auto.MemoryDoctor(false)), "active=cli (fallback)", "unhealthy")
	_, err := strict.MemorySearch("PostgreSQL", "query", 5)
	if err == nil || !search.IsBackendError(err) || !strings.Contains(err.Error(), "qmd HTTP backend unavailable") {
		t.Fatalf("strict http error %v", err)
	}
}

// test_supervised_qmd_http_process_lifecycle_and_search
func TestSupervisedQmdHTTPProcessLifecycleAndSearch(t *testing.T) {
	tmp := t.TempDir()
	vault := makeVault(t, tmp)
	fake := fakeqmd.Script(t, tmp, "fake-qmd", fakeqmd.ModeSupervised, nil)
	srv := newServer(t, vault, func(c *config.Config) { c.QmdBin, c.QmdBackend, c.QmdStartupTimeout = fake, "auto", 5 })
	srv.Start(true)
	sup := srv.Search.Supervisor
	if sup == nil || sup.State() != "running" {
		t.Fatalf("supervisor not running: %v", sup)
	}
	pid := sup.PID()
	if pid == 0 {
		t.Fatal("no pid")
	}
	contains(t, must(t)(srv.MemorySearch("PostgreSQL", "query", 5)), "0.91\tNotes/Alpha.md\t(#sup1)")
	// Linked neighbor Beta is expanded in one hop.
	contains(t, must(t)(srv.MemoryContext("PostgreSQL indexing", 4000, 6)), "Notes/Alpha.md", "Notes/Beta.md")
	contains(t, must(t)(srv.MemoryDoctor(false)), "active=http (supervised)", fmt.Sprintf("pid=%d", pid), "healthy, docs=2")
	srv.Stop()
	if sup.PID() != 0 || sup.State() != "stopped" {
		t.Fatalf("after stop: pid %d state %s", sup.PID(), sup.State())
	}
}

// test_supervised_qmd_failing_binary_falls_back_fast_to_cli
func TestSupervisedQmdFailingBinaryFallsBackFastToCLI(t *testing.T) {
	tmp := t.TempDir()
	vault := makeVault(t, tmp)
	stub := fakeqmd.Stub(t, tmp, "qmd-no-http", "#!/bin/sh\n"+
		"for arg in \"$@\"; do\n"+
		"  if [ \"$arg\" = \"mcp\" ]; then echo \"mcp unsupported\" >&2; exit 2; fi\n"+
		"done\n"+
		"echo \"#cli9,0.82,qmd://vault/Notes/Alpha.md\"\n")
	srv := newServer(t, vault, func(c *config.Config) { c.QmdBin, c.QmdBackend, c.QmdStartupTimeout = stub, "auto", 5 })
	start := time.Now()
	contains(t, must(t)(srv.MemorySearch("PostgreSQL", "query", 5)), "0.82\tNotes/Alpha.md\t(#cli9)")
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("fallback took %v", elapsed)
	}
	contains(t, must(t)(srv.MemoryDoctor(false)), "active=cli (fallback)")
}

// test_cli_flags_for_index_model_and_rerank
func TestCLIFlagsForIndexModelAndRerank(t *testing.T) {
	tmp := t.TempDir()
	vault := makeVault(t, tmp)
	log := filepath.Join(tmp, "calls.log")
	stub := fakeqmd.Stub(t, tmp, "qmd-log", fmt.Sprintf("#!/bin/sh\necho \"$QMD_EMBED_MODEL | $@\" >> '%s'\n", log))
	srv := newServer(t, vault, func(c *config.Config) {
		c.QmdBin, c.QmdIndex, c.QmdEmbedModel, c.QmdBackend, c.QmdRerank = stub, "custom-idx", "hf:example/model.gguf", "cli", false
	})
	must(t)(srv.MemorySearch("anything", "query", 5))
	must(t)(srv.MemorySearch("anything", "search", 5))
	must(t)(srv.MemoryContext("anything", 4000, 6))
	raw, _ := os.ReadFile(log)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) == 0 || lines[0] == "" {
		t.Fatal("qmd was not called")
	}
	for _, line := range lines {
		if !strings.Contains(line, "hf:example/model.gguf") || !strings.Contains(line, "--index custom-idx") {
			t.Fatalf("missing model or index: %q", line)
		}
		if strings.Contains(line, "--no-rerank") != strings.Contains(line, " query ") {
			t.Fatalf("--no-rerank on the wrong call: %q", line)
		}
	}
}

// --- regression tests for the security review ---------------------------------

// test_cli_query_never_starts_with_a_dash
func TestCLIQueryNeverStartsWithADash(t *testing.T) {
	tmp := t.TempDir()
	vault := makeVault(t, tmp)
	log := filepath.Join(tmp, "argv.log")
	stub := fakeqmd.Script(t, tmp, "qmd-argv", fakeqmd.ModeArgvLog, map[string]string{"ENGRAM_FAKE_QMD_LOG": log})
	srv := newServer(t, vault, func(c *config.Config) { c.QmdBin, c.QmdBackend = stub, "cli" })
	for _, mode := range []string{"query", "search", "vsearch"} {
		must(t)(srv.MemorySearch("--force-with-lease semantics", mode, 5))
	}
	must(t)(srv.MemorySearch("  -n 999", "search", 5))
	_, err := srv.MemorySearch("--", "search", 5)
	var verr *search.ValueError
	if !errors.As(err, &verr) || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("dash-only query: %v", err)
	}
	raw, _ := os.ReadFile(log)
	modes := []string{"query", "search", "vsearch", "search"}
	want := []string{"force-with-lease semantics", "force-with-lease semantics", "force-with-lease semantics", "n 999"}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != len(modes) {
		t.Fatalf("calls %v", lines)
	}
	for i, line := range lines {
		var argv []string
		json.Unmarshal([]byte(line), &argv)
		for j, a := range argv {
			if a == modes[i] {
				if argv[j+1] != want[i] {
					t.Fatalf("call %d query %q, want %q", i, argv[j+1], want[i])
				}
				break
			}
		}
	}
}

// test_supervisor_refuses_a_port_someone_else_listens_on
func TestSupervisorRefusesAPortSomeoneElseListensOn(t *testing.T) {
	tmp := t.TempDir()
	vault := makeVault(t, tmp)
	state := &fakeQmd{}
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback:", err)
	}
	foreign := &http.Server{Handler: state}
	go foreign.Serve(ln)
	defer foreign.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	stub := fakeqmd.Stub(t, tmp, "qmd-cli-only", "#!/bin/sh\n"+
		"for arg in \"$@\"; do\n"+
		"  if [ \"$arg\" = \"mcp\" ]; then echo \"EADDRINUSE\" >&2; exit 1; fi\n"+
		"done\n"+
		"echo \"#cli1,0.70,qmd://vault/Notes/Beta.md\"\n")
	srv := newServer(t, vault, func(c *config.Config) {
		c.QmdBin, c.QmdBackend, c.QmdPort, c.QmdStartupTimeout = stub, "auto", port, 3
	})
	srv.Start(true)
	out := must(t)(srv.MemorySearch("PostgreSQL", "query", 5))
	contains(t, out, "Notes/Beta.md\t(#cli1)")
	if strings.Contains(out, "#abc123") {
		t.Fatal("results came from the foreign server")
	}
	if n := state.count(); n != 0 {
		t.Fatalf("engram sent %d requests to a process it did not start", n)
	}
	contains(t, srv.Search.Supervisor.LastError(), "did not start")
}

// test_supervisor_does_not_trust_an_answer_after_its_child_died
func TestSupervisorDoesNotTrustAnAnswerAfterItsChildDied(t *testing.T) {
	tmp := t.TempDir()
	vault := makeVault(t, tmp)
	stub := fakeqmd.Stub(t, tmp, "qmd-dies", "#!/bin/sh\nexit 1\n")
	srv := newServer(t, vault, func(c *config.Config) { c.QmdBin, c.QmdBackend, c.QmdStartupTimeout = stub, "auto", 3 })
	sup := srv.Search.Supervisor
	if sup == nil {
		t.Fatal("no supervisor")
	}
	// A foreign server answers while engram's own child is already gone.
	sup.SetInitialize(func(context.Context, *search.HTTPClient, time.Duration) error {
		sup.WaitChild(5 * time.Second)
		return nil
	})
	sup.Start(false)
	if client := sup.EnsureReady(0, false); client != nil {
		t.Fatal("trusted an answer after the child died")
	}
	if sup.State() != "failed" {
		t.Fatalf("state %s", sup.State())
	}
	contains(t, sup.LastError(), "not engram's qmd")
}

// --- Go-specific risks -----------------------------------------------------

// TestConcurrentStopWaitsForTheChild calls Stop from several goroutines; each
// must return only once the supervised child is gone.
func TestConcurrentStopWaitsForTheChild(t *testing.T) {
	tmp := t.TempDir()
	vault := makeVault(t, tmp)
	fake := fakeqmd.Script(t, tmp, "fake-qmd", fakeqmd.ModeSupervised, nil)
	srv := newServer(t, vault, func(c *config.Config) { c.QmdBin, c.QmdBackend, c.QmdStartupTimeout = fake, "auto", 5 })
	srv.Start(true)
	sup := srv.Search.Supervisor
	pid := sup.PID()
	if pid == 0 {
		t.Fatal("not running")
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sup.Stop()
			if err := syscall.Kill(pid, 0); err == nil {
				t.Error("Stop returned while the child was still running")
			}
		}()
	}
	// Searches racing the stop must fall back, not crash.
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			srv.MemorySearch("PostgreSQL", "query", 5)
		}()
	}
	wg.Wait()
	if sup.State() != "stopped" {
		t.Fatalf("state %s", sup.State())
	}
}

// stopRecorder is a Syncer that records, when it is stopped, whether the
// supervised qmd was already gone.
type stopRecorder struct {
	vaultsync.Disabled
	sup         *search.Supervisor
	pid         int
	qmdGoneLast bool
	stopped     bool
}

func (r *stopRecorder) Stop() {
	r.stopped = true
	r.qmdGoneLast = r.sup.PID() == 0 && syscall.Kill(r.pid, 0) != nil
}

// Stop is final: a search still in flight during shutdown, or one after it,
// must not start a new qmd that nothing would stop. And qmd is stopped
// before sync, whose stop can wait out a git command.
func TestStopIsFinalAndStopsSearchBeforeSync(t *testing.T) {
	tmp := t.TempDir()
	vault := makeVault(t, tmp)
	fake := fakeqmd.Script(t, tmp, "fake-qmd", fakeqmd.ModeSupervised, nil)
	srv := newServer(t, vault, func(c *config.Config) { c.QmdBin, c.QmdBackend, c.QmdStartupTimeout = fake, "auto", 5 })
	srv.Start(true)
	sup := srv.Search.Supervisor
	pid := sup.PID()
	if pid == 0 {
		t.Fatal("not running")
	}
	rec := &stopRecorder{sup: sup, pid: pid}
	srv.Sync = rec

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		srv.Stop()
	}()
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			srv.MemorySearch("PostgreSQL", "query", 5)
		}()
	}
	wg.Wait()
	if !rec.stopped || !rec.qmdGoneLast {
		t.Fatalf("sync stopped %v, with qmd already gone %v", rec.stopped, rec.qmdGoneLast)
	}
	// Neither a forced restart (which skips the spawn cooldown), nor Start,
	// nor a search brings qmd back.
	if c := sup.EnsureReady(0, true); c != nil {
		t.Fatal("EnsureReady returned a client after Stop")
	}
	sup.Start(true)
	contains(t, must(t)(srv.MemorySearch("PostgreSQL", "query", 5)), "(#cli1)")
	if sup.PID() != 0 || sup.State() != "stopped" {
		t.Fatalf("after Stop: pid %d, state %s", sup.PID(), sup.State())
	}
	// Nor does a write schedule an embedding pass.
	srv.Search.ScheduleEmbed()
	srv.Search.RunEmbedNowAsync()
	if lines := strings.Join(srv.Search.DoctorLines(false), "\n"); strings.Contains(lines, "refresh pending") {
		t.Fatalf("embedding scheduled after Stop:\n%s", lines)
	}
}
