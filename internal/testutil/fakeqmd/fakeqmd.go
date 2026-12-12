// Package fakeqmd lets a test binary stand in for the qmd executable, so the
// tests need neither qmd nor a Python interpreter.
//
// A test package calls RunIfRequested first thing in TestMain. Script writes
// a small shell wrapper that re-executes the test binary with ENGRAM_FAKE_QMD
// set to a mode; RunIfRequested then behaves like that mode of qmd and exits.
package fakeqmd

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	// ModeSupervised serves qmd's MCP over HTTP on [::1] for `mcp --http`
	// and prints one CLI hit otherwise.
	ModeSupervised = "supervised"
	// ModeArgvLog appends its argv as JSON to $ENGRAM_FAKE_QMD_LOG.
	ModeArgvLog = "argv-log"
	// ModeHang writes its pid to $ENGRAM_FAKE_QMD_PIDFILE for `mcp` and
	// then sleeps forever without answering.
	ModeHang = "hang"
	// ModeHangServe is ModeHang that also serves MCP on its port, so the
	// supervisor sees it as ready. It answers status and never answers a
	// query, which holds a search open for as long as qmd lives.
	ModeHangServe = "hang-serve"
)

// RunIfRequested acts as qmd and exits when ENGRAM_FAKE_QMD is set.
func RunIfRequested() {
	mode := os.Getenv("ENGRAM_FAKE_QMD")
	if mode == "" {
		return
	}
	args := os.Args[1:]
	switch mode {
	case ModeSupervised:
		if slices.Contains(args, "mcp") && slices.Contains(args, "--http") {
			serve(args, func(name string) any {
				if name == "status" {
					return map[string]any{"structuredContent": map[string]any{"totalDocuments": 2, "needsEmbedding": 0}}
				}
				hit := map[string]any{"docid": "#sup1", "file": "vault/Notes/Alpha.md", "score": 0.91}
				return map[string]any{"structuredContent": map[string]any{"results": []any{hit}}}
			})
		}
		fmt.Println("#cli1,0.50,qmd://vault/Notes/Beta.md")
	case ModeArgvLog:
		line, _ := json.Marshal(args)
		f, err := os.OpenFile(os.Getenv("ENGRAM_FAKE_QMD_LOG"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err == nil {
			f.Write(append(line, '\n'))
			f.Close()
		}
	case ModeHang, ModeHangServe:
		if slices.Contains(args, "mcp") {
			os.WriteFile(os.Getenv("ENGRAM_FAKE_QMD_PIDFILE"), []byte(strconv.Itoa(os.Getpid())), 0o644)
			if mode == ModeHangServe {
				serve(args, func(name string) any {
					if name == "query" {
						select {}
					}
					return map[string]any{"structuredContent": map[string]any{"totalDocuments": 0, "needsEmbedding": 0}}
				})
			}
			for {
				time.Sleep(time.Minute)
			}
		}
	default:
		fmt.Fprintln(os.Stderr, "unknown fake qmd mode", mode)
		os.Exit(2)
	}
	os.Exit(0)
}

// serve answers MCP JSON-RPC on [::1]:<--port> until killed.
func serve(args []string, call func(name string) any) {
	port := "0"
	if i := slices.Index(args, "--port"); i >= 0 && i+1 < len(args) {
		port = args[i+1]
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("::1", port))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		var result any = map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}}
		if req.Method != "initialize" {
			result = call(req.Params.Name)
		}
		body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
		w.Header().Set("Content-Type", "application/json")
		w.Write(body)
	}))
	os.Exit(1)
}

// Script writes an executable named name in dir that runs the test binary
// as a fake qmd in mode, with extra environment variables.
func Script(t testing.TB, dir, name, mode string, env map[string]string) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	vars := []string{"ENGRAM_FAKE_QMD=" + shellQuote(mode)}
	for k, v := range env {
		vars = append(vars, k+"="+shellQuote(v))
	}
	slices.Sort(vars)
	body := "#!/bin/sh\nexec env " + strings.Join(vars, " ") + " " + shellQuote(exe) + " \"$@\"\n"
	return Stub(t, dir, name, body)
}

// Stub writes an executable shell script and returns its path.
func Stub(t testing.TB, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
