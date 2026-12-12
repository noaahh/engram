package server

import (
	"bytes"
	"context"
	"log"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// A panic in one request becomes an error for that request and a stack trace
// in the log; the server and the session carry on.
func TestPanicInAHandlerFailsOnlyThatRequest(t *testing.T) {
	srv, _ := fixtureServer(t)
	srv.SyncResources()
	logs := &syncBuffer{}
	srv.Logger = log.New(logs, "", 0)
	cs := connect(t, srv, nil)
	ctx := context.Background()

	search := srv.Search
	srv.Search = nil // memory_search now dereferences a nil backend
	out, isErr := callTool(t, cs, "memory_search", map[string]any{"query": "seed"})
	srv.Search = search
	if !isErr || !strings.Contains(out, "Error executing tool memory_search: internal error: runtime error") {
		t.Fatalf("tool: error %v, %q", isErr, out)
	}

	uri := srv.ResourceURIs()[0]
	v := srv.Vault
	srv.Vault = nil // and so does resources/read
	_, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: uri})
	srv.Vault = v
	if err == nil || !strings.Contains(err.Error(), "internal error: runtime error") {
		t.Fatalf("resource: %v", err)
	}

	for _, want := range []string{"panic in tool memory_search: runtime error", "panic in resources/read: runtime error", "goroutine ", "server.(*Server).MemorySearch"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("log lacks %q:\n%s", want, logs.String())
		}
	}
	// The same session still works, writes included (the vault lock was not
	// left held).
	if out, isErr := callTool(t, cs, "memory_get", map[string]any{"note": "Seed"}); isErr || !strings.Contains(out, "original truth") {
		t.Fatalf("after the panics: %v %q", isErr, out)
	}
	if _, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: uri}); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.MemoryAppendDaily("after a panic", nil); err != nil {
		t.Fatal(err)
	}
}

// A panic while a write holds the vault lock releases it.
func TestPanicInsideAWriteReleasesTheVaultLock(t *testing.T) {
	srv, _ := fixtureServer(t)
	logs := &syncBuffer{}
	srv.Logger = log.New(logs, "", 0)
	cs := connect(t, srv, nil)
	syncer := srv.Sync
	srv.Sync = nil // the write calls s.Sync.Enabled() with the lock held
	_, isErr := callTool(t, cs, "memory_append_daily", map[string]any{"text": "x"})
	srv.Sync = syncer
	if !isErr || !strings.Contains(logs.String(), "panic in tool memory_append_daily") {
		t.Fatalf("error %v, log:\n%s", isErr, logs.String())
	}
	if !srv.vaultLock.TryLock() {
		t.Fatal("the vault lock is still held")
	}
	srv.vaultLock.Unlock()
}
