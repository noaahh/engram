// Package search runs searches and index maintenance through qmd: a
// supervised or external `qmd mcp --http` server, with the qmd CLI as fallback.
package search

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/noaahh/engram/internal/version"
)

// ProtocolVersion is the MCP protocol version engram speaks to qmd.
const ProtocolVersion = "2025-06-18"

// Hit is a normalised search result from either backend.
type Hit struct {
	DocID string
	Score float64
	Path  string
}

// Error is a backend failure: qmd unreachable, failing or missing. Callers
// that degrade gracefully (memory_context) treat it as a failed mode, where
// other errors are the caller's own mistake.
type Error struct{ Msg string }

func (e *Error) Error() string { return e.Msg }

func backendErrorf(format string, args ...any) error {
	return &Error{Msg: fmt.Sprintf(format, args...)}
}

// IsBackendError reports whether err is an Error.
func IsBackendError(err error) bool {
	var e *Error
	return errors.As(err, &e)
}

// httpError is a failed qmd HTTP call; it is turned into a fallback, never
// shown to the agent directly.
type httpError struct{ msg string }

func (e *httpError) Error() string { return e.msg }

func httpErrorf(format string, args ...any) error {
	return &httpError{msg: fmt.Sprintf(format, args...)}
}

// sanitizeTypedQuery normalises a query for qmd's single-line typed sub-query grammar.
func sanitizeTypedQuery(query string) string {
	cleaned := strings.Join(fields(query), " ")
	if strings.Count(cleaned, `"`)%2 == 1 {
		cleaned = strings.ReplaceAll(cleaned, `"`, " ")
		cleaned = strings.Join(fields(cleaned), " ")
	}
	return cleaned
}

// parseJSONRPCBody reads a JSON-RPC response delivered as JSON or SSE.
func parseJSONRPCBody(contentType, body string) (map[string]any, error) {
	ctype := strings.ToLower(contentType)
	trimmed := strings.TrimLeft(body, " \t\r\n\v\f")
	if strings.Contains(ctype, "text/event-stream") || strings.HasPrefix(trimmed, "event:") || strings.HasPrefix(trimmed, "data:") {
		var events []string
		var current []string
		for _, raw := range splitLines(body) {
			line := strings.TrimSuffix(raw, "\r")
			if line == "" {
				if len(current) > 0 {
					events = append(events, strings.Join(current, "\n"))
					current = nil
				}
				continue
			}
			if strings.HasPrefix(line, "data:") {
				current = append(current, strings.TrimLeft(line[5:], " "))
			}
		}
		if len(current) > 0 {
			events = append(events, strings.Join(current, "\n"))
		}
		for _, payload := range events {
			var parsed any
			if err := json.Unmarshal([]byte(payload), &parsed); err != nil {
				continue
			}
			if m, ok := parsed.(map[string]any); ok {
				_, hasResult := m["result"]
				_, hasError := m["error"]
				if hasResult || hasError {
					return m, nil
				}
			}
		}
		return nil, httpErrorf("qmd HTTP SSE response contained no JSON-RPC payload")
	}
	var parsed any
	if err := json.Unmarshal([]byte(body), &parsed); err != nil {
		return nil, httpErrorf("invalid JSON from qmd HTTP server: %v", err)
	}
	m, ok := parsed.(map[string]any)
	if !ok {
		return nil, httpErrorf("unexpected non-object JSON-RPC response from qmd HTTP server")
	}
	return m, nil
}

// splitLines splits on \n, keeping \r for the caller to trim, after the SSE
// rule that \r\n, \r and \n all end a line.
func splitLines(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.Split(s, "\n")
}

// HTTPClient is a stateless streamable-HTTP JSON-RPC client for `qmd mcp --http`.
type HTTPClient struct {
	URL     string
	Timeout time.Duration
	reqID   atomic.Int64
	http    *http.Client
}

// NewHTTPClient returns a client for url with a per-call timeout.
func NewHTTPClient(url string, timeout time.Duration) *HTTPClient {
	return &HTTPClient{URL: url, Timeout: timeout, http: &http.Client{}}
}

func (c *HTTPClient) rpc(ctx context.Context, method string, params any, timeout time.Duration) (map[string]any, error) {
	if timeout <= 0 {
		timeout = c.Timeout
	}
	payload, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      c.reqID.Add(1),
		"method":  method,
		"params":  params,
	})
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(payload))
	if err != nil {
		return nil, httpErrorf("cannot reach qmd HTTP server at %s: %v", c.URL, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, httpErrorf("cannot reach qmd HTTP server at %s: %v", c.URL, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, httpErrorf("cannot reach qmd HTTP server at %s: %v", c.URL, err)
	}
	body := strings.ToValidUTF8(string(raw), "�")
	if resp.StatusCode >= 400 {
		detail := strings.TrimSpace(body)
		if r := []rune(detail); len(r) > 200 {
			detail = string(r[:200])
		}
		return nil, httpErrorf("HTTP %d from qmd (%s): %s", resp.StatusCode, c.URL, detail)
	}
	ctype := resp.Header.Get("Content-Type")
	if ctype == "" {
		ctype = "application/json"
	}
	message, err := parseJSONRPCBody(ctype, body)
	if err != nil {
		return nil, err
	}
	if e, ok := message["error"]; ok {
		detail := fmt.Sprint(e)
		if em, ok := e.(map[string]any); ok {
			if msg, ok := em["message"]; ok {
				detail = fmt.Sprint(msg)
			}
		}
		return nil, httpErrorf("qmd JSON-RPC error: %s", detail)
	}
	result, ok := message["result"].(map[string]any)
	if !ok {
		return nil, httpErrorf("qmd JSON-RPC response missing result object")
	}
	return result, nil
}

// Initialize performs the MCP initialize handshake, used as a readiness probe.
func (c *HTTPClient) Initialize(ctx context.Context, timeout time.Duration) error {
	_, err := c.rpc(ctx, "initialize", map[string]any{
		"protocolVersion": ProtocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "engram", "version": version.Version},
	}, timeout)
	return err
}

// CallTool calls a qmd tool and turns a tool error into an error.
func (c *HTTPClient) CallTool(ctx context.Context, name string, args map[string]any, timeout time.Duration) (map[string]any, error) {
	result, err := c.rpc(ctx, "tools/call", map[string]any{"name": name, "arguments": args}, timeout)
	if err != nil {
		return nil, err
	}
	if isErr, _ := result["isError"].(bool); isErr {
		var texts []string
		if content, ok := result["content"].([]any); ok {
			for _, item := range content {
				if m, ok := item.(map[string]any); ok {
					if t, ok := m["text"].(string); ok {
						texts = append(texts, t)
					} else {
						texts = append(texts, "")
					}
				}
			}
		}
		msg := strings.TrimSpace(strings.Join(texts, " "))
		if msg == "" {
			msg = "unknown error"
		}
		return nil, httpErrorf("qmd tool '%s' error: %s", name, msg)
	}
	return result, nil
}

// Status returns qmd's structured status.
func (c *HTTPClient) Status(ctx context.Context, timeout time.Duration) (map[string]any, error) {
	result, err := c.CallTool(ctx, "status", map[string]any{}, timeout)
	if err != nil {
		return nil, err
	}
	if s, ok := result["structuredContent"].(map[string]any); ok {
		return s, nil
	}
	return map[string]any{"raw": result}, nil
}

// SearchOptions are the qmd query parameters shared by both backends.
type SearchOptions struct {
	Mode           string
	Collection     string
	Limit          int
	Rerank         bool
	CandidateLimit int
}

// Search runs a query, lexical (search) or vector (vsearch) search through qmd's query tool.
func (c *HTTPClient) Search(ctx context.Context, query string, o SearchOptions) ([]Hit, error) {
	args := map[string]any{"collections": []string{o.Collection}, "limit": o.Limit}
	switch o.Mode {
	case "query":
		args["query"] = query
		args["rerank"] = o.Rerank
		if o.Rerank {
			args["candidateLimit"] = o.CandidateLimit
		}
	case "search":
		args["searches"] = []map[string]string{{"type": "lex", "query": sanitizeTypedQuery(query)}}
		args["rerank"] = false
	case "vsearch":
		args["searches"] = []map[string]string{{"type": "vec", "query": sanitizeTypedQuery(query)}}
		args["rerank"] = false
	default:
		return nil, errModeInvalid
	}
	result, err := c.CallTool(ctx, "query", args, 0)
	if err != nil {
		return nil, err
	}
	structured, _ := result["structuredContent"].(map[string]any)
	raw, ok := structured["results"].([]any)
	if !ok {
		return nil, httpErrorf("qmd HTTP query response missing structuredContent.results")
	}
	var hits []Hit
	for _, item := range raw {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		path := jsonStr(m["file"])
		if path == "" {
			path = jsonStr(m["path"])
		}
		if path == "" {
			continue
		}
		hits = append(hits, Hit{DocID: jsonStr(m["docid"]), Score: jsonFloat(m["score"]), Path: path})
	}
	return hits, nil
}

// jsonStr renders a JSON value like Python's str(value or "").
func jsonStr(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case bool:
		if t {
			return "True"
		}
		return ""
	case float64:
		if t == 0 {
			return ""
		}
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'g', -1, 64)
	}
	return fmt.Sprint(v)
}

func jsonFloat(v any) float64 {
	switch t := v.(type) {
	case float64:
		return t
	case bool:
		if t {
			return 1
		}
		return 0
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(t), 64)
		if err != nil {
			return 0
		}
		return f
	}
	return 0
}
