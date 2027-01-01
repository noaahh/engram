package server

import (
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/noaahh/engram/internal/config"
	"github.com/noaahh/engram/internal/vault"
)

func artifactServer(t *testing.T, edit func(*config.Config)) (*Server, string) {
	tmp := t.TempDir()
	os.MkdirAll(filepath.Join(tmp, "vault", "Notes"), 0o755)
	return newServer(t, tmp, func(c *config.Config) {
		c.EmbedDebounce = 9999
		c.MCPTransport = "http"
		c.ArtifactsDir = filepath.Join(tmp, "pages")
		c.AttachRoots = []string{inbox(t, tmp)}
		if edit != nil {
			edit(c)
		}
	}), tmp
}

func artifactToolNames(t *testing.T, srv *Server) string {
	t.Helper()
	a, b := mcp.NewInMemoryTransports()
	if _, err := srv.MCP.Connect(t.Context(), a, nil); err != nil {
		t.Fatal(err)
	}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "1"}, nil).Connect(t.Context(), b, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	res, err := session.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
	}
	return strings.Join(names, " ")
}

var one = 1

func publishFirst(t *testing.T, srv *Server) string {
	t.Helper()
	out := must(t)(srv.ArtifactPublish(artifactPublishArgs{Title: p("Recs: Q1"), HTML: p("<h1>one</h1>"),
		Summary: p("Why recs moved, for [[Recs]]."), Source: p(`thread "42" & more`)}))
	if !strings.Contains(out, "version 1\n") || strings.Contains(out, "WARNINGS") {
		t.Fatalf("publish: %s", out)
	}
	list, _, err := srv.Artifacts.List()
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %v %v", list, err)
	}
	return list[0].Slug
}

func TestArtifactNoteFollowsItsArtifact(t *testing.T) {
	srv, tmp := artifactServer(t, nil)
	slug := publishFirst(t, srv)
	notes := filepath.Join(tmp, "vault", "Artifacts")
	first := read(t, filepath.Join(notes, "Recs Q1.md"))
	meta, _ := vault.Frontmatter(first)
	if src, _ := meta.Get("source"); src != `thread "42" & more` || !strings.Contains(first, "version: 1\n") {
		t.Fatalf("note: %s", first)
	}

	// Renamed, extended and with a longer body: all of that stays.
	moved := filepath.Join(tmp, "vault", "Notes", "Mine.md")
	os.Rename(filepath.Join(notes, "Recs Q1.md"), moved)
	edited := strings.Replace(first, "---\n\nWhy", "tags:\n  - keep\n---\n\nMy own words. Why", 1)
	write(t, moved, edited)
	page := filepath.Join(inbox(t, tmp), "page.html")
	write(t, page, "<h1>two</h1>")
	must(t)(srv.ArtifactPublish(artifactPublishArgs{Slug: &slug, BaseVersion: &one, Path: &page}))
	got := read(t, moved)
	for _, want := range []string{"tags:\n  - keep\n", "version: 2\n", "My own words. Why recs moved", "created: ", "source: "} {
		if strings.Count(got, want) != 1 {
			t.Errorf("note should hold %q once:\n%s", want, got)
		}
	}
	if entries, _ := os.ReadDir(notes); len(entries) != 0 {
		t.Errorf("a second note was written: %v", entries)
	}

	_, err := srv.ArtifactPublish(artifactPublishArgs{Slug: &slug, BaseVersion: &one, HTML: p("x")})
	wantErr(t, err, "which is 2")
	if read(t, moved) != got {
		t.Error("a refused publish changed the note")
	}

	// A new summary replaces the body only; a deleted note comes back.
	two, three := 2, 3
	must(t)(srv.ArtifactPublish(artifactPublishArgs{Slug: &slug, BaseVersion: &two, HTML: p("x"), Summary: p("New [[Recs]]")}))
	if got := read(t, moved); !strings.HasSuffix(got, "---\n\nNew [[Recs]]\n") || !strings.Contains(got, "- keep") {
		t.Errorf("after a new summary: %s", got)
	}
	os.Remove(moved)
	must(t)(srv.ArtifactPublish(artifactPublishArgs{Slug: &slug, BaseVersion: &three, HTML: p("x")}))
	if got := read(t, filepath.Join(notes, "Recs Q1.md")); !strings.Contains(got, "version: 4") {
		t.Errorf("recreated: %s", got)
	}

	out := must(t)(srv.ArtifactGet(artifactGetArgs{Slug: slug, FromLine: 1, MaxLines: 9}))
	if !strings.Contains(out, "live version: 4") || !strings.Contains(out, "url: http://127.0.0.1:8768/a/"+slug) {
		t.Errorf("get: %s", out)
	}
	out = must(t)(srv.ArtifactGet(artifactGetArgs{Slug: slug, Version: &one, File: p("index.html"), FromLine: 1, MaxLines: 9}))
	if !strings.Contains(out, "1\t<h1>one</h1>") {
		t.Errorf("get file: %s", out)
	}
}

func TestArtifactRefusalsPublishNothing(t *testing.T) {
	srv, tmp := artifactServer(t, nil)
	secret := "AKIA" + "IOSFODNN7EXAMPLE"
	for want, a := range map[string]artifactPublishArgs{
		"title is required":        {HTML: p("x"), Summary: p("s")},
		"summary is required":      {HTML: p("x"), Title: p("t")},
		"either path or html":      {Title: p("t"), Summary: p("s")},
		"needs base_version":       {HTML: p("x"), Slug: p("t-1")},
		"goes with slug":           {HTML: p("x"), BaseVersion: &one},
		"no artifact":              {HTML: p("x"), Slug: p("t-1"), BaseVersion: &one},
		"outside the folders":      {Path: p("/etc"), Title: p("t"), Summary: p("s")},
		"index.html: content":      {HTML: &secret, Title: p("t"), Summary: p("s")},
		"content matches secret":   {HTML: p("x"), Title: p("t"), Summary: &secret},
		"malformed or single line": {HTML: p("x"), Title: p("a\nb"), Summary: p("s")},
	} {
		_, err := srv.ArtifactPublish(a)
		wantErr(t, err, strings.TrimPrefix(want, "malformed or "))
	}
	if list, _, _ := srv.Artifacts.List(); len(list) != 0 {
		t.Errorf("published: %v", list)
	}
	if _, err := os.Stat(filepath.Join(tmp, "vault", "Artifacts")); err == nil {
		t.Error("a note was written")
	}
}

func TestArtifactNoteNeverOverwritesAnother(t *testing.T) {
	srv, tmp := artifactServer(t, nil)
	taken := filepath.Join(tmp, "vault", "Artifacts", "Recs Q1.md")
	write(t, taken, "mine\n")
	slug := publishFirst(t, srv)
	if read(t, taken) != "mine\n" {
		t.Fatal("overwrote an unrelated note")
	}
	read(t, filepath.Join(tmp, "vault", "Artifacts", "Recs Q1 "+slug+".md"))
}

func TestArtifactToolsAreOptIn(t *testing.T) {
	for name, c := range map[string]struct {
		edit         func(*config.Config)
		get, publish bool
	}{
		"on":        {nil, true, true},
		"read-only": {func(c *config.Config) { c.ReadOnly = true }, true, false},
		"stdio":     {func(c *config.Config) { c.MCPTransport = "stdio" }, false, false},
		"unset":     {func(c *config.Config) { c.ArtifactsDir = "" }, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			srv, _ := artifactServer(t, c.edit)
			tools := artifactToolNames(t, srv)
			if strings.Contains(tools, "artifact_get") != c.get || strings.Contains(tools, "artifact_publish") != c.publish {
				t.Errorf("tools: %s", tools)
			}
		})
	}
}

func freePort(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestArtifactsHaveTheirOwnPort(t *testing.T) {
	srv, _ := artifactServer(t, func(c *config.Config) { c.MCPPort, c.ArtifactsPort = freePort(t), freePort(t) })
	slug := publishFirst(t, srv)
	done := make(chan error, 1)
	go func() { done <- srv.RunHTTP(io.Discard) }()
	status := func(port int, path string) int {
		for range 100 {
			resp, err := http.Get("http://" + ListenAddress("127.0.0.1", port) + path)
			if err == nil {
				resp.Body.Close()
				return resp.StatusCode
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("port %d never answered", port)
		return 0
	}
	if got := status(srv.Config.ArtifactsPort, "/a/"+slug); got != 200 {
		t.Errorf("viewer: %d", got)
	}
	if got := status(srv.Config.ArtifactsPort, MCPPath); got != 404 {
		t.Errorf("/mcp on the pages' port: %d", got)
	}
	if got := status(srv.Config.MCPPort, "/a/"+slug); got != 404 {
		t.Errorf("a page on the MCP port: %d", got)
	}
	syscall.Kill(os.Getpid(), syscall.SIGTERM)
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("did not stop")
	}
	if _, err := net.DialTimeout("tcp", ListenAddress("127.0.0.1", srv.Config.ArtifactsPort), time.Second); err == nil {
		t.Error("the pages' port is still open")
	}
}

func TestTakenArtifactsPortFailsStartup(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	srv, _ := artifactServer(t, func(c *config.Config) {
		c.MCPPort, c.ArtifactsPort = freePort(t), ln.Addr().(*net.TCPAddr).Port
	})
	wantErr(t, srv.RunHTTP(io.Discard), "cannot serve artifacts")
}

func TestPreviewsAreDrawnOnceInTheBackground(t *testing.T) {
	tmp := t.TempDir()
	// Writes what it was asked to open to the file named by --screenshot.
	browser := filepath.Join(tmp, "browser")
	script := "#!/bin/sh\nfor a; do case $a in --screenshot=*) out=${a#--screenshot=};; esac; done\n" +
		"echo x >>" + tmp + "/runs\nprintf %s \"$a\" >\"$out\"\n"
	if err := os.WriteFile(browser, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	srv, _ := artifactServer(t, func(c *config.Config) { c.ArtifactsBrowser = browser })
	slug := publishFirst(t, srv)
	stop := srv.startPreviews(&net.TCPAddr{Port: 1234})
	wait := func(n int) string {
		for range 200 {
			if png, err := srv.Artifacts.Thumb(slug, n); err == nil {
				return string(png)
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("no preview of version %d", n)
		return ""
	}
	if got := wait(1); got != "http://127.0.0.1:1234/a/"+slug+"?v=1&bare" {
		t.Errorf("opened %q", got)
	}
	must(t)(srv.ArtifactPublish(artifactPublishArgs{Slug: &slug, BaseVersion: &one, HTML: p("x")}))
	wait(2)
	stop()
	if runs := read(t, filepath.Join(tmp, "runs")); runs != "x\nx\n" {
		t.Errorf("browser ran %d times", strings.Count(runs, "x"))
	}
}
