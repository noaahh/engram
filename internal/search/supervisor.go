package search

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/noaahh/engram/internal/config"
	"github.com/noaahh/engram/internal/fsutil"
)

// StopGrace is how long the supervised qmd gets to exit after SIGTERM before
// its process group is killed. It is kept short because a service manager
// allows only a few seconds between SIGTERM and SIGKILL for the whole stop.
const StopGrace = 2 * time.Second

// pickFreePort reserves and releases an ephemeral loopback port (IPv6 first, matching qmd).
func pickFreePort() (int, error) {
	for _, addr := range []string{"[::1]:0", "127.0.0.1:0"} {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			continue
		}
		port := ln.Addr().(*net.TCPAddr).Port
		ln.Close()
		return port, nil
	}
	return 0, errors.New("could not allocate a free loopback port")
}

// portHasListener reports whether something already accepts connections on [::1]:port.
func portHasListener(port int) bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("::1", strconv.Itoa(port)), 200*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// ResolveBinary returns the qmd executable: the path itself when it is a
// file, otherwise the PATH lookup, or "" when neither exists.
func ResolveBinary(binary string) string {
	if fsutil.IsFile(binary) {
		return binary
	}
	if p, err := exec.LookPath(binary); err == nil {
		return p
	}
	return ""
}

// child is one started qmd process.
type child struct {
	cmd    *exec.Cmd
	pid    int
	done   chan struct{} // closed when the process has been reaped
	status string        // exit code as Python reported it, set before done closes
}

func (c *child) exited() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

// Supervisor supervises a local `qmd --index <name> mcp --http --port <port>`
// child, started in its own process group so the whole group can be stopped.
type Supervisor struct {
	cfg *config.Config

	mu                  sync.Mutex
	proc                *child
	port                int
	client              *HTTPClient
	ready               bool
	state               string
	restarts            int
	consecutiveFailures int
	lastAttempt         time.Time
	lastError           string
	stderrTail          []string

	// stopping is non-nil while Stop is waiting for a child to exit, so a
	// second Stop waits for the first instead of returning early.
	stopping chan struct{}
	// closed is set by Stop for good: a search still in flight during
	// shutdown must not start a new child that nothing would stop.
	closed bool

	// initialize probes readiness; tests replace it.
	initialize func(ctx context.Context, c *HTTPClient, timeout time.Duration) error
}

// NewSupervisor returns a stopped supervisor.
func NewSupervisor(cfg *config.Config) *Supervisor {
	return &Supervisor{
		cfg:   cfg,
		state: "stopped",
		initialize: func(ctx context.Context, c *HTTPClient, timeout time.Duration) error {
			return c.Initialize(ctx, timeout)
		},
	}
}

// URL is the child's endpoint, or "" before a port is assigned.
func (s *Supervisor) URL() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.urlLocked()
}

func (s *Supervisor) urlLocked() string {
	if s.port == 0 {
		return ""
	}
	return fmt.Sprintf("http://[::1]:%d/mcp", s.port)
}

// PID is the running child's process id, or 0.
func (s *Supervisor) PID() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.proc != nil && !s.proc.exited() {
		return s.proc.pid
	}
	return 0
}

// State is stopped, starting, running, failed or unavailable.
func (s *Supervisor) State() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.proc != nil && s.proc.exited() && (s.state == "running" || s.state == "starting") {
		s.ready = false
		s.state = "failed"
	}
	return s.state
}

// LastError is the most recent failure, or "".
func (s *Supervisor) LastError() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastError
}

// Restarts counts how often the child was started again.
func (s *Supervisor) Restarts() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.restarts
}

func (s *Supervisor) tailLocked() string {
	if len(s.stderrTail) == 0 {
		return ""
	}
	return s.stderrTail[len(s.stderrTail)-1]
}

func (s *Supervisor) drainStderr(r *os.File) {
	defer r.Close()
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		s.mu.Lock()
		s.stderrTail = append(s.stderrTail, line)
		if len(s.stderrTail) > 20 {
			s.stderrTail = s.stderrTail[len(s.stderrTail)-20:]
		}
		s.mu.Unlock()
	}
}

func (s *Supervisor) cooldown() time.Duration {
	switch {
	case s.consecutiveFailures <= 1:
		return 2 * time.Second
	case s.consecutiveFailures == 2:
		return 10 * time.Second
	}
	return 30 * time.Second
}

func (s *Supervisor) spawnLocked() bool {
	if s.closed {
		return false
	}
	binary := ResolveBinary(s.cfg.QmdBin)
	if binary == "" {
		s.state = "unavailable"
		s.lastError = "qmd binary not found: " + s.cfg.QmdBin
		s.consecutiveFailures++
		s.lastAttempt = time.Now()
		return false
	}
	port := s.cfg.QmdPort
	if port == 0 {
		p, err := pickFreePort()
		if err != nil {
			s.state = "failed"
			s.lastError = "failed to start qmd HTTP server: " + err.Error()
			s.consecutiveFailures++
			s.lastAttempt = time.Now()
			return false
		}
		port = p
	}
	s.stderrTail = nil
	s.lastAttempt = time.Now()
	if portHasListener(port) {
		// Whatever answers there is not the child about to be started; talking to
		// it would send queries to, and trust results from, an unknown process.
		s.state = "failed"
		s.lastError = fmt.Sprintf("port %d on [::1] already has a listener that engram did not start; "+
			"set ENGRAM_QMD_PORT to a free port or 0", port)
		s.consecutiveFailures++
		return false
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		s.state = "failed"
		s.lastError = "failed to start qmd HTTP server: " + err.Error()
		s.consecutiveFailures++
		return false
	}
	cmd := exec.Command(binary, "--index", s.cfg.QmdIndex, "mcp", "--http", "--port", strconv.Itoa(port))
	cmd.Env = s.cfg.QmdEnv()
	cmd.Stdout = nil
	cmd.Stderr = stderrW
	// A new session is also a new process group: the terminal's hangup does
	// not reach it, and Stop signals the whole group.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		stderrR.Close()
		stderrW.Close()
		s.state = "failed"
		s.lastError = "failed to start qmd HTTP server: " + err.Error()
		s.consecutiveFailures++
		return false
	}
	stderrW.Close()
	go s.drainStderr(stderrR)
	c := &child{cmd: cmd, pid: cmd.Process.Pid, done: make(chan struct{})}
	go func() {
		err := cmd.Wait()
		c.status = exitStatus(cmd, err)
		close(c.done)
	}()

	if s.proc != nil {
		s.restarts++
	}
	s.proc = c
	s.port = port
	s.client = NewHTTPClient(s.urlLocked(), seconds(s.cfg.QmdTimeout))
	s.ready = false
	s.state = "starting"
	s.lastError = ""
	return true
}

// exitStatus renders how a process ended the way Python's returncode reads:
// the exit code, or the negative signal number.
func exitStatus(cmd *exec.Cmd, err error) string {
	if ps := cmd.ProcessState; ps != nil {
		if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return strconv.Itoa(-int(ws.Signal()))
		}
		return strconv.Itoa(ps.ExitCode())
	}
	if err != nil {
		return "-1"
	}
	return "0"
}

func seconds(f float64) time.Duration { return time.Duration(f * float64(time.Second)) }

// Start starts the child if it is not running, optionally waiting until ready.
func (s *Supervisor) Start(wait bool) {
	s.mu.Lock()
	if s.proc != nil && !s.proc.exited() {
		s.mu.Unlock()
		return
	}
	ok := s.spawnLocked()
	s.mu.Unlock()
	if ok && wait {
		s.EnsureReady(0, false)
	}
}

// EnsureReady returns a ready client, starting or restarting the child when
// needed, or nil when qmd is not available (yet) or the supervisor was
// stopped. A timeout of zero uses the configured startup timeout.
func (s *Supervisor) EnsureReady(timeout time.Duration, forceRestart bool) *HTTPClient {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	alive := s.proc != nil && !s.proc.exited()
	if alive && s.ready && s.client != nil {
		c := s.client
		s.mu.Unlock()
		return c
	}
	if !alive {
		if s.proc != nil && (s.state == "running" || s.state == "starting") {
			s.lastError = "qmd HTTP process exited with code " + s.proc.status
			if tail := s.tailLocked(); tail != "" {
				s.lastError += ": " + tail
			}
			s.ready = false
			s.state = "failed"
			s.consecutiveFailures++
		}
		if !forceRestart && !s.lastAttempt.IsZero() && time.Since(s.lastAttempt) < s.cooldown() {
			s.mu.Unlock()
			return nil
		}
		if !s.spawnLocked() {
			s.mu.Unlock()
			return nil
		}
	}
	client, proc := s.client, s.proc
	s.mu.Unlock()
	if client == nil || proc == nil {
		return nil
	}

	if timeout <= 0 {
		timeout = seconds(s.cfg.QmdStartupTimeout)
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if proc.exited() {
			s.mu.Lock()
			s.lastError = "qmd HTTP process exited during startup (code " + proc.status + ")"
			if tail := s.tailLocked(); tail != "" {
				s.lastError += ": " + tail
			}
			s.ready = false
			s.state = "failed"
			s.consecutiveFailures++
			s.mu.Unlock()
			return nil
		}
		probe := min(2*time.Second, max(200*time.Millisecond, time.Until(deadline)))
		if err := s.initialize(context.Background(), client, probe); err != nil {
			select {
			case <-proc.done:
			case <-time.After(100 * time.Millisecond):
			}
			continue
		}
		if proc.exited() {
			// Something answered, but the child is gone, so it was not the child.
			s.mu.Lock()
			s.lastError = fmt.Sprintf("qmd exited (code %s) before it became ready; the server "+
				"that answered on port %d is not engram's qmd", proc.status, s.port)
			s.ready = false
			s.state = "failed"
			s.consecutiveFailures++
			s.mu.Unlock()
			return nil
		}
		s.mu.Lock()
		if s.proc == proc {
			s.ready = true
			s.state = "running"
			s.consecutiveFailures = 0
			s.lastError = ""
		}
		s.mu.Unlock()
		return client
	}
	s.mu.Lock()
	s.ready = false
	s.state = "starting"
	s.lastError = fmt.Sprintf("qmd HTTP server did not become ready within %.1fs", s.cfg.QmdStartupTimeout)
	s.mu.Unlock()
	return nil
}

// MarkUnhealthy records a failed call so the next search re-checks the child.
func (s *Supervisor) MarkUnhealthy(reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ready = false
	s.lastError = reason
	if s.proc != nil && s.proc.exited() {
		s.state = "failed"
		s.consecutiveFailures++
	}
}

// Stop signals the child's process group with SIGTERM and, if it has not
// exited after StopGrace, with SIGKILL. It returns once the child is gone,
// and no child is started after it. It is safe to call more than once and
// from several goroutines: a later call waits for the one already in progress.
func (s *Supervisor) Stop() {
	s.mu.Lock()
	s.closed = true
	if s.stopping != nil {
		wait := s.stopping
		s.mu.Unlock()
		<-wait
		return
	}
	proc := s.proc
	s.proc = nil
	s.client = nil
	s.ready = false
	s.state = "stopped"
	if proc == nil {
		s.mu.Unlock()
		return
	}
	done := make(chan struct{})
	s.stopping = done
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		s.stopping = nil
		s.mu.Unlock()
		close(done)
	}()
	if proc.exited() {
		return
	}
	if err := syscall.Kill(-proc.pid, syscall.SIGTERM); err != nil {
		// The group may already be gone while the child is not reaped yet.
		proc.cmd.Process.Signal(syscall.SIGTERM)
	}
	select {
	case <-proc.done:
		return
	case <-time.After(StopGrace):
	}
	if err := syscall.Kill(-proc.pid, syscall.SIGKILL); err != nil {
		proc.cmd.Process.Kill()
	}
	select {
	case <-proc.done:
	case <-time.After(5 * time.Second):
	}
}
