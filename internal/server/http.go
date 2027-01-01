package server

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/noaahh/engram/internal/config"
)

// MCPPath is where the streamable HTTP endpoint is served.
const MCPPath = "/mcp"

// BearerAuth enforces a static bearer token on every request.
func BearerAuth(next http.Handler, token string) http.Handler {
	want := []byte(token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := ""
		if values := r.Header.Values("Authorization"); len(values) > 0 {
			header = values[0]
		}
		header = strings.Trim(header, " \t\n\r\x0b\x0c")
		scheme, provided, _ := strings.Cut(header, " ")
		// Compare raw bytes, so a non-ASCII header is a plain mismatch.
		if asciiLower(scheme) != "bearer" || provided == "" || subtle.ConstantTimeCompare([]byte(provided), want) != 1 {
			body := []byte(`{"error": "unauthorized"}`)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("WWW-Authenticate", "Bearer")
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			w.WriteHeader(http.StatusUnauthorized)
			w.Write(body)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// TransportSecurity holds the Host and Origin patterns a loopback bind accepts.
type TransportSecurity struct {
	Enabled        bool
	AllowedHosts   []string
	AllowedOrigins []string
}

// LoopbackTransportSecurity is DNS-rebinding protection for a loopback bind,
// whatever loopback spelling is used: 127.0.0.2 or LOCALHOST get the same
// protection as 127.0.0.1.
func LoopbackTransportSecurity(host string) TransportSecurity {
	name := strings.ToLower(strings.TrimSpace(host))
	if strings.HasPrefix(name, "[") && strings.HasSuffix(name, "]") {
		name = name[1 : len(name)-1]
	}
	own := name
	if strings.Contains(name, ":") {
		own = "[" + name + "]"
	}
	names := map[string]bool{"127.0.0.1": true, "localhost": true, "[::1]": true, own: true}
	sec := TransportSecurity{Enabled: true}
	for n := range names {
		sec.AllowedHosts = append(sec.AllowedHosts, n+":*")
		sec.AllowedOrigins = append(sec.AllowedOrigins, "http://"+n+":*")
	}
	sort.Strings(sec.AllowedHosts)
	sort.Strings(sec.AllowedOrigins)
	return sec
}

func matchAllowed(value string, allowed []string) bool {
	for _, a := range allowed {
		if value == a {
			return true
		}
		if base, ok := strings.CutSuffix(a, ":*"); ok && strings.HasPrefix(value, base+":") {
			return true
		}
	}
	return false
}

// Guard checks the Content-Type of every POST and, when enabled, the Host
// and Origin headers, with the status codes and texts of the Python SDK.
func (t TransportSecurity) Guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			ct := r.Header.Get("Content-Type")
			if !strings.HasPrefix(strings.ToLower(ct), "application/json") {
				http.Error(w, "Invalid Content-Type header", http.StatusBadRequest)
				return
			}
		}
		if t.Enabled {
			if r.Host == "" || !matchAllowed(r.Host, t.AllowedHosts) {
				http.Error(w, "Invalid Host header", http.StatusMisdirectedRequest)
				return
			}
			if origin := r.Header.Get("Origin"); origin != "" && !matchAllowed(origin, t.AllowedOrigins) {
				http.Error(w, "Invalid Origin header", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// HTTPHandler builds the streamable HTTP handler, enforcing bind and auth rules.
func (s *Server) HTTPHandler() (http.Handler, error) {
	if err := s.Config.ValidateHTTPBind(); err != nil {
		return nil, err
	}
	loopback := config.IsLoopbackHost(s.Config.MCPHost)
	var sec TransportSecurity
	if loopback {
		sec = LoopbackTransportSecurity(s.Config.MCPHost)
	}
	opts := mcp.StreamableHTTPOptions{
		// The SDK's own check only knows loopback binds; for a deliberate
		// non-loopback bind (behind a proxy, with a token) it would refuse
		// requests that arrive over loopback, which the Python version allowed.
		DisableLocalhostProtection: !loopback,
	}
	getServer := func(*http.Request) *mcp.Server { return s.MCP }
	stateful := mcp.NewStreamableHTTPHandler(getServer, &opts)
	statelessOpts := opts
	statelessOpts.Stateless = true
	stateless := mcp.NewStreamableHTTPHandler(getServer, &statelessOpts)
	mux := http.NewServeMux()
	mux.Handle(MCPPath, sec.Guard(routeByProtocol(stateful, stateless)))
	var h http.Handler = mux
	if s.Config.AuthToken != "" {
		h = BearerAuth(h, s.Config.AuthToken)
	}
	return h, nil
}

// sessionlessProtocol is the first protocol version without sessions: from
// 2026-07-28 on, a client states its version, identity and capabilities on
// every request instead of in an initialize handshake.
const sessionlessProtocol = "2026-07-28"

// routeByProtocol sends requests on the sessionless protocol to the stateless
// handler and everything else, initialize included, to the stateful one.
//
// The SDK serves 2026-07-28 only from a stateless handler, and a stateless
// handler has no sessions: no standalone GET stream and no way to send a
// request to the client, which older clients need for elicitation. Serving
// each kind of request from its own handler over one server keeps both, as
// the Python server did. The version is read from the MCP-Protocol-Version
// header, which the 2026-07-28 protocol requires on every request and which
// older clients send after initialize with the version they negotiated.
// Versions compare as dates, as the SDK compares them.
func routeByProtocol(stateful, stateless http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("MCP-Protocol-Version") >= sessionlessProtocol {
			stateless.ServeHTTP(w, r)
			return
		}
		stateful.ServeHTTP(w, r)
	})
}

// ListenAddress is host:port for net.Listen, accepting a bracketed IPv6 host.
func ListenAddress(host string, port int) string {
	h := strings.TrimSpace(host)
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	return net.JoinHostPort(h, strconv.Itoa(port))
}

// stopSignals are the signals that end the server: service managers send
// SIGTERM, a closed terminal sends SIGHUP, Ctrl-C sends SIGINT.
var stopSignals = []os.Signal{syscall.SIGTERM, syscall.SIGHUP, syscall.SIGINT}

// ExitCode is returned by the run functions when a signal ended the server:
// 128 plus the signal number, as a shell reports it.
type ExitCode int

func (e ExitCode) Error() string { return fmt.Sprintf("stopped by signal (exit %d)", int(e)) }

func signalExit(sig os.Signal) error {
	if s, ok := sig.(syscall.Signal); ok {
		return ExitCode(128 + int(s))
	}
	return ExitCode(1)
}

// newHTTPServer sets the timeouts that bound idle and stalled clients without
// touching the streams agents keep open.
//
// ReadHeaderTimeout and ReadTimeout bound a client that trickles its request
// headers or body. IdleTimeout closes a keep-alive connection that sends no
// next request; without it such a connection (one that only ever got a 401,
// say) stays open for good, since an unset IdleTimeout falls back to the
// unset ReadTimeout. None of these cut off an event stream: net/http clears
// the read deadline once the request body is read, and IdleTimeout applies
// only between requests. WriteTimeout stays unset, because its deadline runs
// from the start of the request and would break every MCP stream held open
// longer than that on the next event it carries.
func newHTTPServer(handler http.Handler, logger *log.Logger) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 30 * time.Second,
		ReadTimeout:       ReadTimeout,
		IdleTimeout:       IdleTimeout,
		ErrorLog:          logger,
	}
}

// RunHTTP serves streamable HTTP until a stop signal or a listener error.
//
// On a stop signal the supervised qmd is stopped first, on its own goroutine,
// because service managers allow only a few seconds before SIGKILL and agent
// sessions hold their streams open indefinitely. Open connections then get
// GracefulShutdown before they are closed.
func (s *Server) RunHTTP(logw io.Writer) error {
	handler, err := s.HTTPHandler()
	if err != nil {
		return err
	}
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, stopSignals...)
	defer signal.Stop(sigs)

	ln, err := net.Listen("tcp", ListenAddress(s.Config.MCPHost, s.Config.MCPPort))
	if err != nil {
		return err
	}
	pages, err := s.listenArtifacts()
	if err != nil {
		ln.Close()
		return err
	}
	s.Start(false)
	logger := log.New(logw, "engram: ", log.LstdFlags)
	logger.Printf("serving streamable HTTP on http://%s%s", ln.Addr(), MCPPath)
	srv := newHTTPServer(handler, logger)
	served := make(chan error, 2)
	go func() { served <- srv.Serve(ln) }()
	// A server of its own, because pages must not share an origin with /mcp.
	var pageSrv *http.Server
	stopPreviews := func() {}
	if pages != nil {
		logger.Printf("serving artifacts on http://%s, opened as %s", pages.Addr(), s.Config.ArtifactsURL)
		pageSrv = newHTTPServer(s.artifactHandler(pages.Addr()), logger)
		defer pageSrv.Close() // nothing to drain: it only answers reads
		go func() { served <- pageSrv.Serve(pages) }()
		stopPreviews = s.startPreviews(pages.Addr())
		defer stopPreviews()
	}

	select {
	case err := <-served:
		srv.Close()
		s.Stop()
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case sig := <-sigs:
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			stopPreviews() // kills a browser at work, so this takes no time
			s.Search.Stop()
		}()
		logger.Printf("received %s, shutting down", sig)
		ctx, cancel := context.WithTimeout(context.Background(), GracefulShutdown)
		if err := srv.Shutdown(ctx); err != nil {
			srv.Close()
		}
		cancel()
		<-stopped
		s.Stop()
		return signalExit(sig)
	}
}

// RunStdio serves MCP over stdin and stdout until EOF, a closed stdout or a
// stop signal.
func (s *Server) RunStdio() error {
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, stopSignals...)
	defer signal.Stop(sigs)
	s.Start(false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- s.MCP.Run(ctx, &mcp.StdioTransport{}) }()
	select {
	case err := <-served:
		s.Stop()
		// EOF on stdin and a broken stdout both mean the client went away.
		if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, io.EOF) && !errors.Is(err, syscall.EPIPE) {
			return err
		}
		return nil
	case sig := <-sigs:
		s.Stop()
		return signalExit(sig)
	}
}
