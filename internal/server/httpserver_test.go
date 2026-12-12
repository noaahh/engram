package server

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/noaahh/engram/internal/config"
	"github.com/noaahh/engram/internal/testutil/fakeqmd"
)

// serveHTTP serves srv's MCP handler from newHTTPServer on a loopback port.
func serveHTTP(t *testing.T, srv *Server) string {
	t.Helper()
	handler, err := srv.HTTPHandler()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hs := newHTTPServer(handler, log.New(io.Discard, "", 0))
	go hs.Serve(ln)
	t.Cleanup(func() { hs.Close() })
	return ln.Addr().String()
}

func rawRequest(t *testing.T, conn net.Conn, br *bufio.Reader, req string) *http.Response {
	t.Helper()
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// An idle keep-alive connection is closed after IdleTimeout and a stalled
// request body after ReadTimeout, while an MCP event stream stays open past
// both and keeps carrying events.
func TestIdleConnectionsCloseButStreamsStayOpen(t *testing.T) {
	oldIdle, oldRead := IdleTimeout, ReadTimeout
	IdleTimeout, ReadTimeout = 300*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { IdleTimeout, ReadTimeout = oldIdle, oldRead })
	srv := newServer(t, t.TempDir(), func(c *config.Config) { c.AuthToken = "tok" })
	addr := serveHTTP(t, srv)

	// A client that got its 401 and then sends nothing is disconnected.
	idle, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	br := bufio.NewReader(idle)
	resp := rawRequest(t, idle, br, "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d", resp.StatusCode)
	}
	start := time.Now()
	idle.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := br.ReadByte(); err != io.EOF {
		t.Fatalf("idle connection: got %v, want EOF", err)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("idle connection closed after %v", took)
	}

	// A client that stops halfway through its body is cut off too.
	slow, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer slow.Close()
	io.WriteString(slow, "POST /mcp HTTP/1.1\r\nHost: "+addr+"\r\nAuthorization: Bearer tok\r\n"+
		"Content-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"jsonrpc\"")
	start = time.Now()
	slow.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadAll(slow); err != nil {
		t.Fatalf("stalled body: %v", err)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("stalled body cut off after %v", took)
	}

	// An MCP session's standalone event stream outlives several of both.
	auth := "Authorization: Bearer tok\r\nHost: " + addr + "\r\nMCP-Protocol-Version: 2025-06-18\r\n"
	post := func(conn net.Conn, br *bufio.Reader, session, body string) *http.Response {
		header := auth + "Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n"
		if session != "" {
			header += "Mcp-Session-Id: " + session + "\r\n"
		}
		return rawRequest(t, conn, br, "POST /mcp HTTP/1.1\r\n"+header+
			"Content-Length: "+strconv.Itoa(len(body))+"\r\n\r\n"+body)
	}
	c1, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	b1 := bufio.NewReader(c1)
	resp = post(c1, b1, "", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`)
	io.Copy(io.Discard, resp.Body)
	session := resp.Header.Get("Mcp-Session-Id")
	if resp.StatusCode != http.StatusOK || session == "" {
		t.Fatalf("initialize: status %d, session %q", resp.StatusCode, session)
	}
	resp = post(c1, b1, session, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	io.Copy(io.Discard, resp.Body)

	stream, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	sr := bufio.NewReader(stream)
	resp = rawRequest(t, stream, sr, "GET /mcp HTTP/1.1\r\n"+auth+"Accept: text/event-stream\r\nMcp-Session-Id: "+session+"\r\n\r\n")
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("stream: status %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	stream.SetReadDeadline(time.Time{})
	lines := make(chan string, 16)
	ended := make(chan error, 1)
	go func(body io.Reader) {
		scanner := bufio.NewScanner(body)
		for scanner.Scan() {
			lines <- scanner.Text()
		}
		ended <- fmt.Errorf("stream closed: %v", scanner.Err())
	}(resp.Body)
	select {
	case err := <-ended:
		t.Fatalf("the event stream ended after %v: %v", time.Since(start), err)
	case <-time.After(5 * IdleTimeout):
	}
	// The session still answers. The first connection was idle all along and
	// so was closed: a new one is needed.
	c2, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	resp = post(c2, bufio.NewReader(c2), session, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "memory_get") {
		t.Fatalf("tools/list: status %d %.200s", resp.StatusCode, body)
	}
	// And the stream still carries what the server sends on it, which a
	// WriteTimeout would have broken by now.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for ss := range srv.MCP.Sessions() {
		go ss.Ping(ctx, nil)
	}
	for {
		select {
		case line := <-lines:
			if strings.Contains(line, `"method":"ping"`) {
				return
			}
		case err := <-ended:
			t.Fatalf("the event stream ended: %v", err)
		case <-ctx.Done():
			t.Fatal("no ping arrived on the event stream")
		}
	}
}

// The 2026-07-28 protocol has no standalone event stream: a GET on it is
// refused, and the long-lived connection is instead the response to a slow
// call, which must outlive IdleTimeout and ReadTimeout as the GET stream of
// a session does.
func TestSlowSessionlessCallOutlivesTheTimeouts(t *testing.T) {
	oldIdle, oldRead := IdleTimeout, ReadTimeout
	IdleTimeout, ReadTimeout = 300*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { IdleTimeout, ReadTimeout = oldIdle, oldRead })
	tmp := t.TempDir()
	slowQmd := fakeqmd.Stub(t, tmp, "slow-qmd", "#!/bin/sh\ncase \" $* \" in *\" search \"*) sleep 2;; esac\nexit 0\n")
	srv := newServer(t, tmp, func(c *config.Config) { c.QmdBin = slowQmd })
	addr := serveHTTP(t, srv)

	req, _ := http.NewRequest(http.MethodGet, "http://"+addr+MCPPath, nil)
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("MCP-Protocol-Version", "2026-07-28")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET on 2026-07-28: status %d", resp.StatusCode)
	}

	start := time.Now()
	status, _, body := rawPost(t, addr, map[string]string{"MCP-Protocol-Version": "2026-07-28",
		"Mcp-Method": "tools/call", "Mcp-Name": "memory_search"},
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"memory_search",`+
			`"arguments":{"query":"slow","mode":"search"},`+strings.Replace(sessionlessMeta, "%s", "{}", 1)+`}}`)
	took := time.Since(start)
	msg := rpcMessage(t, body)
	if status != http.StatusOK || msg["result"] == nil || took < 2*time.Second {
		t.Fatalf("slow call: status %d after %v: %q", status, took, body)
	}
}
