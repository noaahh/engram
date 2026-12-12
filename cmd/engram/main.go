// Command engram is a file-over-app MCP memory server for coding agents.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/noaahh/engram/internal/config"
	"github.com/noaahh/engram/internal/fsutil"
	"github.com/noaahh/engram/internal/search"
	"github.com/noaahh/engram/internal/server"
	"github.com/noaahh/engram/internal/starter"
	"github.com/noaahh/engram/internal/version"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, config.FromEnviron))
}

// run executes the command line and returns the exit status.
func run(argv []string, stdout, stderr io.Writer, getenv func(string) (string, bool)) int {
	if len(argv) > 0 && argv[0] == "crypt" {
		return cmdCrypt(argv[1:], stdout, stderr, getenv)
	}
	a, req := parseArgs(argv, version.Version)
	if req != nil {
		return writeExit(req, stdout, stderr)
	}
	var code int
	var err error
	switch a.command {
	case "init":
		code = cmdInit(a, stdout, stderr)
	case "index":
		code, err = cmdIndex(a, stdout, getenv)
	case "doctor":
		code, err = cmdDoctor(a, stdout, getenv)
	default:
		code, err = cmdServe(a, stderr, getenv)
	}
	var exit server.ExitCode
	if errors.As(err, &exit) {
		return int(exit)
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return code
}

func cmdInit(a *args, stdout, stderr io.Writer) int {
	vault, created, err := starter.InitVault(a.directory, starter.Options{
		NotesDir: a.notesDir, DailyDir: a.dailyDir, AttachmentsDir: a.attachmentsDir,
		SchemaFile: a.schemaFile, Force: a.force,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Initialized engram vault at %s\n", vault)
	for _, p := range created {
		fmt.Fprintf(stdout, "  created %s\n", fsutil.Rel(vault, p))
	}
	fmt.Fprintln(stdout, "\nNext steps:")
	fmt.Fprintf(stdout, "  1. Review and customize %s\n", fsutil.Normalize(vault+"/"+a.schemaFile))
	fmt.Fprintf(stdout, "  2. Build the search index: ENGRAM_VAULT=%s engram index\n", vault)
	fmt.Fprintf(stdout, "  3. Run the server:         ENGRAM_VAULT=%s engram\n", vault)
	return 0
}

func cmdIndex(a *args, stdout io.Writer, getenv func(string) (string, bool)) (int, error) {
	cfg, err := config.Load(getenv, config.Overrides{Vault: a.vault})
	if err != nil {
		return 1, err
	}
	messages, err := search.BuildIndex(cfg, !a.noEmbed)
	if err != nil {
		return 1, err
	}
	for _, line := range messages {
		fmt.Fprintln(stdout, line)
	}
	return 0, nil
}

func cmdDoctor(a *args, stdout io.Writer, getenv func(string) (string, bool)) (int, error) {
	cfg, err := config.Load(getenv, config.Overrides{Vault: a.vault})
	if err != nil {
		return 1, err
	}
	if !fsutil.IsDir(cfg.Vault) {
		return 1, fmt.Errorf("vault not found at %s; check ENGRAM_VAULT", cfg.Vault)
	}
	srv := server.New(cfg)
	defer srv.Stop()
	report, err := srv.MemoryDoctor(a.fix)
	if err != nil {
		return 1, err
	}
	fmt.Fprintln(stdout, report)
	return 0, nil
}

func cmdServe(a *args, stderr io.Writer, getenv func(string) (string, bool)) (int, error) {
	ov := config.Overrides{Vault: a.vault, Host: a.host, Port: a.port}
	if a.http {
		t := "http"
		ov.Transport = &t
	}
	if a.readOnly {
		ro := true
		ov.ReadOnly = &ro
	}
	cfg, err := config.Load(getenv, ov)
	if err != nil {
		return 1, err
	}
	if !fsutil.IsDir(cfg.Vault) {
		return 1, fmt.Errorf("vault not found at %s; check ENGRAM_VAULT or run `engram init`", cfg.Vault)
	}
	// A Go program dies of SIGPIPE when it writes to a closed stdout or
	// stderr, which is how a stdio client that went away shows up. Catching
	// the signal turns that into an EPIPE write error, so the server shuts
	// down the ordinary way and stops its qmd. Notify rather than Ignore,
	// because an ignored signal stays ignored in qmd and git across exec.
	signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)
	srv := server.New(cfg)
	if cfg.MCPTransport == "http" {
		return 0, srv.RunHTTP(stderr)
	}
	return 0, srv.RunStdio()
}
