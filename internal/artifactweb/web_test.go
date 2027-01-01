package artifactweb

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/noaahh/engram/internal/artifact"
)

func setup(t *testing.T) (http.Handler, string, string) {
	t.Helper()
	dir := t.TempDir()
	store, err := artifact.Open(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	meta := artifact.Meta{Title: "<b>Recs</b> report", Source: "thread 42", Note: "Artifacts/Recs.md"}
	files := []artifact.File{{Path: "index.html", Data: []byte("first")}, {Path: "a.svg", Data: []byte("<svg/>")}}
	if _, err := store.Publish("recs-1", 0, meta, files); err != nil {
		t.Fatal(err)
	}
	files[0].Data = []byte("second")
	if _, err := store.Publish("recs-1", 1, meta, files); err != nil {
		t.Fatal(err)
	}
	return Handler(store, []string{"localhost", "::1", "Box.ts.net"}), "/raw/recs-1/2/", dir
}

func do(h http.Handler, method, target, host string, header ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	r.Host = host
	for i := 0; i < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestHostAllowList(t *testing.T) {
	h, _, _ := setup(t)
	for host, want := range map[string]int{
		"localhost:8768": 200, "LOCALHOST": 200, "[::1]:8768": 200, "[::1]": 200, "box.ts.net": 200,
		"evil.test": 421, "": 421, "localhost.evil.test": 421, "localhost;script-src *": 421, "localhost:1;x": 421,
	} {
		if got := do(h, "GET", "/", host).Code; got != want {
			t.Errorf("host %q: status %d, want %d", host, got, want)
		}
	}
}

func TestRawFilesAreSandboxed(t *testing.T) {
	h, raw, _ := setup(t)
	for path, kind := range map[string]string{"": "text/html; charset=utf-8", "index.html": "text/html; charset=utf-8", "a.svg": "image/svg+xml"} {
		w := do(h, "GET", raw+path, "localhost:8768")
		csp := w.Header().Get("Content-Security-Policy")
		if w.Code != 200 || w.Header().Get("Content-Type") != kind || w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("%q: %d %v", path, w.Code, w.Header())
		}
		for _, want := range []string{"sandbox allow-scripts", "default-src 'none'", "connect-src 'none'", "form-action 'none'",
			"frame-src 'none'", "base-uri 'none'", "frame-ancestors 'self' http://localhost:8768 https://localhost:8768"} {
			if !strings.Contains(csp, want) {
				t.Errorf("%q: policy lacks %q: %s", path, want, csp)
			}
		}
		if strings.Contains(csp, "allow-same-origin") {
			t.Errorf("%q: same origin allowed", path)
		}
	}
	etag := do(h, "GET", raw, "localhost").Header().Get("ETag")
	if w := do(h, "GET", raw, "localhost", "If-None-Match", etag); w.Code != 304 {
		t.Errorf("unchanged page: %d", w.Code)
	}
	w := do(h, "GET", raw, "localhost", "Sec-Fetch-Dest", "document")
	if w.Code != 303 || w.Header().Get("Location") != "/a/recs-1?v=2" {
		t.Errorf("top-level page: %d %q", w.Code, w.Header().Get("Location"))
	}
	if w := do(h, "GET", raw, "localhost", "Sec-Fetch-Dest", "iframe"); w.Code != 200 || w.Body.String() != "second" {
		t.Errorf("framed page: %d %q", w.Code, w.Body)
	}
}

func TestGalleryAndViewer(t *testing.T) {
	h, _, dir := setup(t)
	get := func(target string) string {
		t.Helper()
		w := do(h, "GET", target, "localhost")
		if csp := w.Header().Get("Content-Security-Policy"); w.Code != 200 || strings.Contains(csp, "unsafe") ||
			!strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(csp, styleHash) {
			t.Fatalf("%s: %d %s", target, w.Code, csp)
		}
		if strings.Contains(w.Body.String(), "<b>") || strings.Contains(w.Body.String(), "ZgotmplZ") {
			t.Fatalf("%s is not escaped: %s", target, w.Body)
		}
		return w.Body.String()
	}
	if body := get("/?q=THREAD"); !strings.Contains(body, `href="/a/recs-1"`) || !strings.Contains(body, "v2") {
		t.Errorf("gallery: %s", body)
	}
	if body := get("/?q=nope"); !strings.Contains(body, "Nothing matches") {
		t.Errorf("empty search: %s", body)
	}
	if body := get("/a/recs-1"); !strings.Contains(body, `src="/raw/recs-1/2/"`) || strings.Contains(body, "older version") ||
		!strings.Contains(body, `sandbox="`+sandbox+`"`) || !strings.Contains(body, "Artifacts/Recs.md") {
		t.Errorf("viewer: %s", body)
	}
	if body := get("/a/recs-1?v=1"); !strings.Contains(body, `src="/raw/recs-1/1/"`) || !strings.Contains(body, "older version") {
		t.Errorf("old version: %s", body)
	}
	os.MkdirAll(filepath.Join(dir, "broken"), 0o755)
	if body := get("/"); !strings.Contains(body, "1 artifact cannot be read") || strings.Contains(body, "broken") {
		t.Errorf("a broken artifact is hidden: %s", body)
	}
	if w := do(h, "GET", "/a/broken", "localhost"); w.Code != 500 || strings.Contains(w.Body.String(), dir) {
		t.Errorf("broken: %d %s", w.Code, w.Body)
	}
}

func TestRefusals(t *testing.T) {
	h, raw, _ := setup(t)
	for target, want := range map[string]int{
		"/a/nope-1": 404, "/a/UP": 404, "/a/recs-1?v=9": 404, "/a/recs-1?v=x": 404, raw + "nope": 404,
		"/raw/recs-1/9/": 404, "/raw/recs-1/x/": 404, raw + "%2e%2e/artifact.json": 404, "/mcp": 404,
	} {
		if got := do(h, "GET", target, "localhost").Code; got != want {
			t.Errorf("%s: %d, want %d", target, got, want)
		}
	}
	for _, method := range []string{"POST", "PUT", "DELETE", "OPTIONS"} {
		if got := do(h, method, "/", "localhost").Code; got != 405 {
			t.Errorf("%s: %d", method, got)
		}
	}
}

func TestPreviews(t *testing.T) {
	h, _, dir := setup(t)
	if w := do(h, "GET", "/thumb/recs-1/2", "localhost"); w.Code != 404 {
		t.Errorf("missing preview: %d", w.Code)
	}
	if body := do(h, "GET", "/", "localhost").Body.String(); strings.Contains(body, "<img") {
		t.Error("the gallery links a preview that is not there")
	}
	os.WriteFile(filepath.Join(dir, "recs-1", "2.webp"), []byte("image"), 0o644)
	if w := do(h, "GET", "/thumb/recs-1/2", "localhost"); w.Code != 200 || w.Body.String() != "image" {
		t.Errorf("preview: %d %q", w.Code, w.Body)
	}
	if body := do(h, "GET", "/", "localhost").Body.String(); !strings.Contains(body, `src="/thumb/recs-1/2"`) {
		t.Error("the gallery does not show the preview")
	}
	if body := do(h, "GET", "/a/recs-1?bare", "localhost").Body.String(); strings.Contains(body, "<nav>") || !strings.Contains(body, "<iframe") {
		t.Error("the bare viewer is not just the page")
	}
}
