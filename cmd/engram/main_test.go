package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/noaahh/engram/internal/config"
	"github.com/noaahh/engram/internal/testutil/fakeqmd"
)

func TestMain(m *testing.M) {
	fakeqmd.RunIfRequested()
	// The shutdown tests run the real command in a child process.
	if os.Getenv("ENGRAM_TEST_RUN_MAIN") == "1" {
		os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, config.FromEnviron))
	}
	os.Exit(m.Run())
}

func runCLI(argv []string, env map[string]string) (string, string, int) {
	var out, errOut bytes.Buffer
	code := run(argv, &out, &errOut, config.FromMap(env))
	return out.String(), errOut.String(), code
}

// test_cli_init_creates_neutral_starter
func TestCLIInitCreatesNeutralStarter(t *testing.T) {
	vault := filepath.Join(t.TempDir(), "my-vault")
	out, _, code := runCLI([]string{"init", vault}, nil)
	if code != 0 || !strings.Contains(out, "Initialized engram vault") {
		t.Fatalf("exit %d: %s", code, out)
	}
	for _, d := range []string{"Notes", "Daily", "Attachments"} {
		if st, err := os.Stat(filepath.Join(vault, d)); err != nil || !st.IsDir() {
			t.Fatalf("%s missing", d)
		}
	}
	agents, _ := os.ReadFile(filepath.Join(vault, "AGENTS.md"))
	if !bytes.Contains(agents, []byte("memory_schema")) || !bytes.Contains(agents, []byte("memory_save")) {
		t.Fatal(string(agents))
	}
	if _, errOut, code := runCLI([]string{"init", vault}, nil); code == 0 || !strings.Contains(errOut, "already exists; pass --force") {
		t.Fatalf("re-init without --force: exit %d %s", code, errOut)
	}
	if _, errOut, code := runCLI([]string{"init", vault, "--force"}, nil); code != 0 {
		t.Fatalf("--force: exit %d %s", code, errOut)
	}
}

// test_cli_index_runs_qmd_collection_context_update_and_embed
func TestCLIIndexRunsQmdCollectionContextUpdateAndEmbed(t *testing.T) {
	tmp := t.TempDir()
	vault := filepath.Join(tmp, "vault")
	runCLI([]string{"init", vault}, nil)
	log := filepath.Join(tmp, "qmd.log")
	stub := fakeqmd.Stub(t, tmp, "qmd-stub", fmt.Sprintf("#!/bin/sh\necho \"$@\" >> '%s'\nexit 0\n", log))
	out, errOut, code := runCLI([]string{"index"}, map[string]string{
		"ENGRAM_VAULT": vault, "ENGRAM_QMD_BIN": stub, "ENGRAM_QMD_INDEX": "test-idx", "ENGRAM_QMD_COLLECTION": "test-col",
	})
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	for _, want := range []string{"created collection 'test-col'", "lexical index updated", "embeddings updated"} {
		if !strings.Contains(out, want) {
			t.Fatalf("%q not in %s", want, out)
		}
	}
	calls, _ := os.ReadFile(log)
	text := string(calls)
	for _, want := range []string{"--index test-idx collection add", "--name test-col", "--index test-idx update", "--index test-idx embed"} {
		if !strings.Contains(text, want) {
			t.Fatalf("%q not in calls:\n%s", want, text)
		}
	}
	if n := strings.Count(text, "--index test-idx context add qmd://test-col"); n != 3 {
		t.Fatalf("%d context calls:\n%s", n, text)
	}
}

// test_cli_doctor_and_missing_vault_error
func TestCLIDoctorAndMissingVaultError(t *testing.T) {
	_, errOut, code := runCLI([]string{"doctor"}, nil)
	if code != 1 || !strings.Contains(errOut, "error: ENGRAM_VAULT is required") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	tmp := t.TempDir()
	vault := filepath.Join(tmp, "vault")
	runCLI([]string{"init", vault}, nil)
	stub := fakeqmd.Stub(t, tmp, "qmd", "#!/bin/sh\nexit 0\n")
	out, errOut, code := runCLI([]string{"doctor"}, map[string]string{
		"ENGRAM_VAULT": vault, "ENGRAM_QMD_BIN": stub, "ENGRAM_QMD_BACKEND": "cli",
	})
	if code != 0 || !strings.Contains(out, "server code: current") || !strings.Contains(out, "search backend: mode=cli") {
		t.Fatalf("exit %d: %s %s", code, out, errOut)
	}
}

// test_read_only_flag_survives_either_side_of_the_subcommand
func TestReadOnlyFlagSurvivesEitherSideOfTheSubcommand(t *testing.T) {
	for _, argv := range [][]string{{"--read-only"}, {"--read-only", "serve"}, {"serve", "--read-only"}} {
		t.Run(strings.Join(argv, " "), func(t *testing.T) {
			a, req := parseArgs(argv, "test")
			if req != nil || !a.readOnly {
				t.Fatalf("args %+v, exit %v", a, req)
			}
		})
	}
}

// test_flags_before_a_subcommand_are_kept
func TestFlagsBeforeASubcommandAreKept(t *testing.T) {
	a, req := parseArgs([]string{"--http", "--host", "127.0.0.1", "--vault", "/v", "serve"}, "test")
	if req != nil || !a.http || *a.host != "127.0.0.1" || *a.vault != "/v" {
		t.Fatalf("args %+v, exit %v", a, req)
	}
	a, _ = parseArgs([]string{"--vault", "/v", "index"}, "test")
	if a.vault == nil || *a.vault != "/v" {
		t.Fatal("--vault before index was dropped")
	}
	a, _ = parseArgs([]string{"serve"}, "test")
	if a.readOnly {
		t.Fatal("read-only without the flag")
	}
}

// TestArgumentErrors checks argparse-style errors and abbreviations.
func TestArgumentErrors(t *testing.T) {
	for _, tc := range []struct {
		argv []string
		code int
		want string
	}{
		{[]string{"--version"}, 0, "engram test\n"},
		{[]string{"--re", "--version"}, 0, "engram test\n"},
		{[]string{"bogus"}, 2, "engram: error: argument command: invalid choice: 'bogus' (choose from 'serve', 'init', 'index', 'doctor')"},
		{[]string{"--port", "x"}, 2, "engram: error: argument --port: invalid int value: 'x'"},
		{[]string{"--host"}, 2, "engram: error: argument --host: expected one argument"},
		{[]string{"--v"}, 2, "engram: error: ambiguous option: --v could match --version, --vault"},
		{[]string{"index", "--http"}, 2, "engram: error: unrecognized arguments: --http"},
		{[]string{"init"}, 2, "engram init: error: the following arguments are required: directory"},
	} {
		_, req := parseArgs(tc.argv, "test")
		if req == nil || req.code != tc.code || !strings.Contains(req.stdout+req.stderr, tc.want) {
			t.Fatalf("%v: got %+v", tc.argv, req)
		}
	}
	a, req := parseArgs([]string{"--po=8790", "serve", "--ht", "--read"}, "test")
	if req != nil || *a.port != 8790 || !a.http || !a.readOnly {
		t.Fatalf("abbreviations: %+v %v", a, req)
	}
}

// --- shutdown --------------------------------------------------------------

func freePort(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func alive(pid int) bool { return syscall.Kill(pid, 0) == nil }

func waitFor(timeout time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return cond()
}

type servedEngram struct {
	cmd    *exec.Cmd
	port   int
	qmdPID int
	exited chan error
}

// startEngram runs `engram --http` in a child process with a fake qmd in mode
// and waits until both are up.
func startEngram(t *testing.T, mode string) *servedEngram {
	t.Helper()
	tmp := t.TempDir()
	vault := filepath.Join(tmp, "vault")
	os.MkdirAll(filepath.Join(vault, "Notes"), 0o755)
	pidfile := filepath.Join(tmp, "qmd.pid")
	fake := fakeqmd.Script(t, tmp, "qmd", mode, map[string]string{"ENGRAM_FAKE_QMD_PIDFILE": pidfile})
	port := freePort(t)
	exe, _ := os.Executable()
	cmd := exec.Command(exe, "--http")
	cmd.Env = append(os.Environ(),
		"ENGRAM_TEST_RUN_MAIN=1",
		"ENGRAM_VAULT="+vault,
		"ENGRAM_QMD_BIN="+fake,
		"ENGRAM_QMD_BACKEND=auto",
		"ENGRAM_QMD_STARTUP_TIMEOUT=1",
		"ENGRAM_MCP_PORT="+strconv.Itoa(port),
	)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	s := &servedEngram{cmd: cmd, port: port, exited: make(chan error, 1)}
	go func() { s.exited <- cmd.Wait() }()
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			<-s.exited
		}
		if s.qmdPID != 0 && alive(s.qmdPID) {
			syscall.Kill(s.qmdPID, syscall.SIGKILL)
		}
		if t.Failed() {
			t.Logf("engram stderr:\n%s", stderr.String())
		}
	})
	if !waitFor(15*time.Second, func() bool {
		b, err := os.ReadFile(pidfile)
		if err != nil {
			return false
		}
		s.qmdPID, err = strconv.Atoi(strings.TrimSpace(string(b)))
		return err == nil
	}) {
		t.Fatal("server never started its qmd process")
	}
	if !alive(s.qmdPID) {
		t.Fatal("qmd is not running")
	}
	if !waitFor(15*time.Second, func() bool {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 500*time.Millisecond)
		if err == nil {
			c.Close()
		}
		return err == nil
	}) {
		t.Fatal("server never listened")
	}
	return s
}

// stop signals the server and returns how long it took to exit and its status.
func (s *servedEngram) stop(t *testing.T, sig syscall.Signal) (time.Duration, int) {
	t.Helper()
	start := time.Now()
	if err := s.cmd.Process.Signal(sig); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-s.exited:
		elapsed := time.Since(start)
		var exit *exec.ExitError
		if err != nil && !errors.As(err, &exit) {
			t.Fatal(err)
		}
		return elapsed, s.cmd.ProcessState.ExitCode()
	case <-time.After(20 * time.Second):
		t.Fatal("server did not exit within 20s of the signal")
	}
	return 0, 0
}

// test_signal_stops_supervised_qmd
//
// A client that never finishes its request, like an agent session that keeps
// its stream open, must not keep the server or its qmd alive.
func TestSignalStopsSupervisedQmd(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGHUP} {
		t.Run(sig.String(), func(t *testing.T) {
			s := startEngram(t, fakeqmd.ModeHang)
			hanging, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", s.port), 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer hanging.Close()
			hanging.Write([]byte("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 100\r\n\r\n"))
			time.Sleep(300 * time.Millisecond)

			elapsed, code := s.stop(t, sig)
			if want := 128 + int(sig); code != want {
				t.Fatalf("exit status %d, want %d", code, want)
			}
			if elapsed > 5*time.Second {
				t.Fatalf("exit took %v", elapsed)
			}
			if !waitFor(15*time.Second, func() bool { return !alive(s.qmdPID) }) {
				t.Fatal("qmd process outlived the server")
			}
		})
	}
}

// TestSignalWithOpenMCPStreamStopsPromptly holds a real MCP client
// connection open against a server whose supervised qmd is up, sends
// SIGTERM, and requires qmd to be gone well before the 2 s grace for open
// connections runs out. A client on 2025-11-25 has a session and keeps its
// standalone SSE stream open for the whole session. The 2026-07-28 protocol
// has no sessions and no standalone stream, so there the open connection is
// a search still waiting for qmd.
func TestSignalWithOpenMCPStreamStopsPromptly(t *testing.T) {
	for _, version := range []string{"2025-11-25", "2026-07-28"} {
		t.Run(version, func(t *testing.T) {
			s := startEngram(t, fakeqmd.ModeHangServe)
			ctx := context.Background()
			wire := &streamWatch{base: http.DefaultTransport, getOpen: make(chan struct{})}
			client := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "1"}, nil)
			session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
				Endpoint:   fmt.Sprintf("http://127.0.0.1:%d/mcp", s.port),
				HTTPClient: &http.Client{Transport: wire},
			}, &mcp.ClientSessionOptions{ProtocolVersion: version})
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close()
			if got := session.InitializeResult().ProtocolVersion; got != version {
				t.Fatalf("negotiated %q", got)
			}
			if _, err := session.ListTools(ctx, nil); err != nil {
				t.Fatal(err)
			}
			searchDone := make(chan time.Time, 1)
			if version == "2025-11-25" {
				select {
				case <-wire.getOpen:
				case <-time.After(5 * time.Second):
					t.Fatal("the session never opened its event stream")
				}
			} else {
				go func() {
					session.CallTool(ctx, &mcp.CallToolParams{Name: "memory_search",
						Arguments: map[string]any{"query": "anything", "mode": "search"}})
					searchDone <- time.Now()
				}()
				time.Sleep(500 * time.Millisecond)
				select {
				case <-searchDone:
					t.Fatal("the search finished before the signal")
				default:
				}
			}
			qmdGone := make(chan time.Duration, 1)
			start := time.Now()
			go func() {
				if waitFor(20*time.Second, func() bool { return !alive(s.qmdPID) }) {
					qmdGone <- time.Since(start)
				}
			}()
			elapsed, code := s.stop(t, syscall.SIGTERM)
			if code != 143 {
				t.Fatalf("exit status %d, want 143", code)
			}
			if elapsed > 3500*time.Millisecond {
				t.Fatalf("exit took %v with a connection open", elapsed)
			}
			select {
			case gone := <-qmdGone:
				if gone > 1500*time.Millisecond {
					t.Fatalf("qmd lived %v after SIGTERM", gone)
				}
				t.Logf("qmd gone after %v, engram exited after %v", gone, elapsed)
			case <-time.After(15 * time.Second):
				t.Fatal("qmd process outlived the server")
			}
			if version == "2026-07-28" {
				select {
				case done := <-searchDone:
					t.Logf("the open search ended %v after the signal", done.Sub(start))
				case <-time.After(5 * time.Second):
					t.Fatal("the open search never ended")
				}
			}
		})
	}
}

// streamWatch closes getOpen once a GET event stream has been answered.
type streamWatch struct {
	base    http.RoundTripper
	once    sync.Once
	getOpen chan struct{}
}

func (w *streamWatch) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := w.base.RoundTrip(req)
	if err == nil && req.Method == http.MethodGet && resp.StatusCode == http.StatusOK {
		w.once.Do(func() { close(w.getOpen) })
	}
	return resp, err
}

// A stdio client that goes away closes engram's stdout. The next response
// must end the server the ordinary way, stopping its qmd, not kill it with
// SIGPIPE and leave qmd running without a parent.
func TestClosedStdoutStopsStdioServerAndQmd(t *testing.T) {
	tmp := t.TempDir()
	vault := filepath.Join(tmp, "vault")
	os.MkdirAll(filepath.Join(vault, "Notes"), 0o755)
	pidfile := filepath.Join(tmp, "qmd.pid")
	fake := fakeqmd.Script(t, tmp, "qmd", fakeqmd.ModeHangServe, map[string]string{"ENGRAM_FAKE_QMD_PIDFILE": pidfile})
	exe, _ := os.Executable()
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(),
		"ENGRAM_TEST_RUN_MAIN=1",
		"ENGRAM_VAULT="+vault,
		"ENGRAM_QMD_BIN="+fake,
		"ENGRAM_QMD_BACKEND=auto",
		"ENGRAM_QMD_STARTUP_TIMEOUT=1",
	)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout = stdoutW
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stdoutW.Close()
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	qmdPID := 0
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			<-exited
		}
		if qmdPID != 0 && alive(qmdPID) {
			syscall.Kill(qmdPID, syscall.SIGKILL)
		}
		if t.Failed() {
			t.Logf("engram stderr:\n%s", stderr.String())
		}
	})
	if !waitFor(15*time.Second, func() bool {
		b, err := os.ReadFile(pidfile)
		if err == nil {
			qmdPID, err = strconv.Atoi(strings.TrimSpace(string(b)))
		}
		return err == nil
	}) {
		t.Fatal("server never started its qmd process")
	}
	stdoutR.Close()
	stdin.Write([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}` + "\n"))
	select {
	case <-exited:
	case <-time.After(15 * time.Second):
		t.Fatal("server kept running after its stdout closed")
	}
	if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		t.Fatalf("server was killed by %v", ws.Signal())
	}
	if code := cmd.ProcessState.ExitCode(); code != 0 {
		t.Fatalf("exit status %d", code)
	}
	if !waitFor(15*time.Second, func() bool { return !alive(qmdPID) }) {
		t.Fatal("qmd process outlived the server")
	}
}
