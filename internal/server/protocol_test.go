package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/noaahh/engram/internal/fsutil"
)

// wireLog records the HTTP exchanges of an MCP client.
type wireLog struct {
	mu        sync.Mutex
	base      http.RoundTripper
	exchanges []wireExchange
}

type wireExchange struct {
	method, version, sessionSent, sessionGot, body string
	status                                         int
}

func (l *wireLog) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	resp, err := l.base.RoundTrip(req)
	if err != nil {
		return resp, err
	}
	l.mu.Lock()
	l.exchanges = append(l.exchanges, wireExchange{
		method:      req.Method,
		version:     req.Header.Get("MCP-Protocol-Version"),
		sessionSent: req.Header.Get("Mcp-Session-Id"),
		sessionGot:  resp.Header.Get("Mcp-Session-Id"),
		body:        string(body),
		status:      resp.StatusCode,
	})
	l.mu.Unlock()
	return resp, nil
}

func (l *wireLog) snapshot() []wireExchange {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]wireExchange(nil), l.exchanges...)
}

// connectHTTP connects an SDK client pinned to version over real HTTP.
func connectHTTP(t *testing.T, addr, version string, opts *mcp.ClientOptions) (*mcp.ClientSession, *wireLog) {
	t.Helper()
	log := &wireLog{base: http.DefaultTransport}
	client := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "1"}, opts)
	cs, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint:   "http://" + addr + MCPPath,
		HTTPClient: &http.Client{Transport: log},
	}, &mcp.ClientSessionOptions{ProtocolVersion: version})
	if err != nil {
		t.Fatalf("connect on %s: %v", version, err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs, log
}

// One running HTTP handler serves a client on the sessionless 2026-07-28
// protocol and clients on the older, session-based versions, with every
// kind of call working for both: listing tools, reading, writing, reading a
// resource, and the near-duplicate question answered yes, answered no, and
// skipped for a client that cannot be asked.
func TestHTTPServesSessionlessAndSessionClients(t *testing.T) {
	srv, _ := fixtureServer(t)
	addr := serveHTTP(t, srv)
	note := linked("See [[Seed]].")
	cases := []struct {
		version                     string
		fresh, accepted, declined   string
		unasked                     string
		wantSessions, wantNoSession bool
	}{
		{"2026-07-28", "Lighthouse", "Seeda", "Seedb", "Seedc", false, true},
		{"2025-11-25", "Orchard", "Seedd", "Seede", "Seedf", true, false},
		{"2025-06-18", "Quarry", "Seedg", "Seedh", "Seedi", true, false},
	}
	for _, tc := range cases {
		t.Run(tc.version, func(t *testing.T) {
			var answer string
			var asked []string
			cs, log := connectHTTP(t, addr, tc.version, &mcp.ClientOptions{
				ElicitationHandler: func(_ context.Context, req *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
					asked = append(asked, req.Params.Message)
					if answer == "accept" {
						return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"create": true}}, nil
					}
					return &mcp.ElicitResult{Action: "decline"}, nil
				},
			})
			if got := cs.InitializeResult().ProtocolVersion; got != tc.version {
				t.Fatalf("negotiated %q, want %q", got, tc.version)
			}

			tools := toolNames(t, cs)
			if len(tools) != 10 || tools["memory_save"] == nil || tools["memory_get"] == nil {
				t.Fatalf("tools: %v", keys(tools))
			}
			out, isErr := callTool(t, cs, "memory_get", map[string]any{"note": "Notes/Seed.md"})
			if isErr || !strings.Contains(out, "Seed note body, the original truth.") {
				t.Fatalf("memory_get: %q", out)
			}
			out, isErr = callTool(t, cs, "memory_save", map[string]any{"path": "Notes/" + tc.fresh + ".md", "content": note})
			if isErr || !strings.HasPrefix(out, "created Notes/"+tc.fresh+".md") {
				t.Fatalf("memory_save: %q", out)
			}
			res, err := cs.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: "memory://Notes/" + tc.fresh + ".md"})
			if err != nil || len(res.Contents) != 1 || res.Contents[0].Text != note {
				t.Fatalf("resource read: %v %+v", err, res)
			}

			answer = "accept"
			out, isErr = callTool(t, cs, "memory_save", map[string]any{"path": "Notes/" + tc.accepted + ".md", "content": note})
			if isErr || !strings.HasPrefix(out, "created Notes/"+tc.accepted+".md") || !fsutil.Exists(filepath.Join(srv.Vault.Root, "Notes", tc.accepted+".md")) {
				t.Fatalf("accepted: %q", out)
			}
			answer = "decline"
			out, isErr = callTool(t, cs, "memory_save", map[string]any{"path": "Notes/" + tc.declined + ".md", "content": note})
			if isErr || !strings.HasPrefix(out, "not created; extend the canonical note instead: [[Seed]]") || fsutil.Exists(filepath.Join(srv.Vault.Root, "Notes", tc.declined+".md")) {
				t.Fatalf("declined: %q", out)
			}
			if len(asked) != 2 || !strings.Contains(asked[0], "Create the new note '"+tc.accepted+"'?") {
				t.Fatalf("questions asked: %q", asked)
			}

			// A client without the elicitation capability gets the warning
			// and the note, never an error and never a silent create.
			plain, _ := connectHTTP(t, addr, tc.version, nil)
			out, isErr = callTool(t, plain, "memory_save", map[string]any{"path": "Notes/" + tc.unasked + ".md", "content": note})
			if isErr || !strings.HasPrefix(out, "created Notes/"+tc.unasked+".md") || !strings.Contains(out, "similar notes exist: [[Seed]]") {
				t.Fatalf("no elicitation capability: %q", out)
			}

			// The new protocol is served without sessions, the old ones with.
			var sessions, posts int
			for _, ex := range log.snapshot() {
				if ex.method == http.MethodPost {
					posts++
				}
				if ex.sessionGot != "" {
					sessions++
				}
				if tc.wantNoSession && (ex.version != tc.version || ex.method != http.MethodPost) {
					t.Errorf("sessionless client sent %s with version %q", ex.method, ex.version)
				}
			}
			if posts == 0 || (sessions > 0) != tc.wantSessions {
				t.Fatalf("%d posts, %d responses with a session id", posts, sessions)
			}
		})
	}
}

func rawPost(t *testing.T, addr string, headers map[string]string, body string) (int, http.Header, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "http://"+addr+MCPPath, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

// rpcMessage extracts the JSON-RPC message from a JSON or SSE response body.
func rpcMessage(t *testing.T, body string) map[string]any {
	t.Helper()
	data := body
	if i := strings.Index(body, "data: "); i >= 0 && !strings.HasPrefix(strings.TrimSpace(body), "{") {
		data = body[i+len("data: "):]
		if j := strings.Index(data, "\n"); j >= 0 {
			data = data[:j]
		}
	}
	var msg map[string]any
	if err := json.Unmarshal([]byte(data), &msg); err != nil {
		t.Fatalf("not a JSON-RPC message: %v: %q", err, body)
	}
	return msg
}

const sessionlessMeta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28",` +
	`"io.modelcontextprotocol/clientInfo":{"name":"raw","version":"1"},` +
	`"io.modelcontextprotocol/clientCapabilities":%s}`

// A client that settled on 2026-07-28 with an earlier server process keeps
// sending calls after a restart, with no handshake and perhaps the session id
// it had before. A stateful handler refused exactly these with "protocol
// version "2026-07-28" is not supported by this server". The protocol has no
// sessions, so the calls are served. A call that leaves out the per-request
// _meta, which the protocol requires, is refused with 400 and an
// invalid-params error naming the field. A client on an older protocol whose
// session is gone gets 404, on which the 2025 specifications have it
// initialize again.
func TestCallsAfterARestartWithoutAHandshake(t *testing.T) {
	srv, _ := fixtureServer(t)
	srv.SyncResources() // as Start does
	addr := serveHTTP(t, srv)
	modern := func(method, name string) map[string]string {
		return map[string]string{"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": method, "Mcp-Name": name,
			"Mcp-Session-Id": "from-the-previous-process"}
	}
	meta := strings.Replace(sessionlessMeta, "%s", `{}`, 1)

	for _, staleSession := range []bool{false, true} {
		headers := modern("tools/call", "memory_get")
		if !staleSession {
			delete(headers, "Mcp-Session-Id")
		}
		status, header, body := rawPost(t, addr, headers,
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"memory_get","arguments":{"note":"Notes/Seed.md"},`+meta+`}}`)
		msg := rpcMessage(t, body)
		if status != http.StatusOK || header.Get("Mcp-Session-Id") != "" || !strings.Contains(body, "Seed note body") || msg["error"] != nil {
			t.Fatalf("tools/call without a handshake (stale session id %v): %d %q", staleSession, status, body)
		}
	}
	status, _, body := rawPost(t, addr, modern("resources/read", "memory://Notes/Seed.md"),
		`{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"memory://Notes/Seed.md",`+meta+`}}`)
	if status != http.StatusOK || !strings.Contains(body, "Seed note body") {
		t.Fatalf("resources/read without a handshake: %d %q", status, body)
	}

	status, _, body = rawPost(t, addr, modern("tools/call", "memory_get"),
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"memory_get","arguments":{"note":"Notes/Seed.md"}}}`)
	msg := rpcMessage(t, body)
	errObj, _ := msg["error"].(map[string]any)
	if status != http.StatusBadRequest || errObj == nil || errObj["code"] != float64(jsonrpc.CodeInvalidParams) ||
		!strings.Contains(errObj["message"].(string), "_meta") {
		t.Fatalf("call without _meta: %d %q", status, body)
	}

	legacy := map[string]string{"MCP-Protocol-Version": "2025-06-18", "Mcp-Session-Id": "from-the-previous-process"}
	status, _, body = rawPost(t, addr, legacy, `{"jsonrpc":"2.0","id":4,"method":"tools/list"}`)
	if status != http.StatusNotFound {
		t.Fatalf("old session after a restart: %d %q", status, body)
	}
	status, header, _ := rawPost(t, addr, nil,
		`{"jsonrpc":"2.0","id":5,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"raw","version":"1"}}}`)
	if status != http.StatusOK || header.Get("Mcp-Session-Id") == "" {
		t.Fatalf("initialize again: %d", status)
	}
}

// The near-duplicate question over raw HTTP on 2026-07-28: an input-required
// result, then the same call again with the answer.
func TestSessionlessNearDuplicateQuestionOverRawHTTP(t *testing.T) {
	srv, _ := fixtureServer(t)
	addr := serveHTTP(t, srv)
	headers := map[string]string{"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "memory_save"}
	meta := strings.Replace(sessionlessMeta, "%s", `{"elicitation":{"form":{}}}`, 1)
	content, _ := json.Marshal(linked("See [[Seed]]."))
	call := func(id int, path, extra string) map[string]any {
		status, _, body := rawPost(t, addr, headers, `{"jsonrpc":"2.0","id":`+string(rune('0'+id))+
			`,"method":"tools/call","params":{"name":"memory_save","arguments":{"path":"`+path+`","content":`+string(content)+`},`+extra+meta+`}}`)
		if status != http.StatusOK {
			t.Fatalf("status %d: %q", status, body)
		}
		return rpcMessage(t, body)
	}
	first := call(1, "Notes/Seedj.md", "")
	result, _ := first["result"].(map[string]any)
	requests, _ := result["inputRequests"].(map[string]any)
	if result["resultType"] != "input_required" || requests["create_anyway"] == nil {
		t.Fatalf("first call: %v", first)
	}
	if fsutil.Exists(filepath.Join(srv.Vault.Root, "Notes", "Seedj.md")) {
		t.Fatal("created before the answer")
	}
	for _, tc := range []struct {
		answer, want string
		created      bool
	}{
		{`{"action":"decline"}`, "not created; extend the canonical note instead: [[Seed]]", false},
		{`{"action":"accept","content":{"create":true}}`, "created Notes/Seedj.md", true},
	} {
		msg := call(2, "Notes/Seedj.md", `"inputResponses":{"create_anyway":`+tc.answer+`},`)
		result, _ := msg["result"].(map[string]any)
		content, _ := result["content"].([]any)
		var text string
		if len(content) == 1 {
			text, _ = content[0].(map[string]any)["text"].(string)
		}
		if !strings.HasPrefix(text, tc.want) || fsutil.Exists(filepath.Join(srv.Vault.Root, "Notes", "Seedj.md")) != tc.created {
			t.Fatalf("answer %s: %v", tc.answer, msg)
		}
	}
}

// The resource results engram builds itself carry the cache hint the SDK
// gives its own results. An empty cacheScope is not a value the protocol
// allows, and the Python MCP client refuses a resources/read answer with one.
func TestResourceResultsCarryAValidCacheScope(t *testing.T) {
	srv, _ := fixtureServer(t)
	srv.SyncResources()
	addr := serveHTTP(t, srv)
	meta := strings.Replace(sessionlessMeta, "%s", `{}`, 1)
	for _, tc := range []struct{ method, name, params string }{
		{"resources/list", "", `{` + meta + `}`},
		{"resources/templates/list", "", `{` + meta + `}`},
		{"resources/read", "memory://Notes/Seed.md", `{"uri":"memory://Notes/Seed.md",` + meta + `}`},
		{"tools/list", "", `{` + meta + `}`},
	} {
		headers := map[string]string{"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": tc.method}
		if tc.name != "" {
			headers["Mcp-Name"] = tc.name
		}
		status, _, body := rawPost(t, addr, headers, `{"jsonrpc":"2.0","id":1,"method":"`+tc.method+`","params":`+tc.params+`}`)
		result, _ := rpcMessage(t, body)["result"].(map[string]any)
		if status != http.StatusOK || result["cacheScope"] != "public" {
			t.Errorf("%s: status %d, cacheScope %v", tc.method, status, result["cacheScope"])
		}
	}
}
