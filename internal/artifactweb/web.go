// Package artifactweb serves published artifacts to browsers, read-only.
//
// The pages are untrusted JavaScript written by agents. They get an opaque
// origin and may load only their own files and a few CDNs, and this handler
// must never share a listener with the MCP endpoint, which needs no token on
// loopback.
package artifactweb

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"mime"
	"net"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/noaahh/engram/internal/artifact"
	"github.com/noaahh/engram/internal/vault"
)

//go:embed style.css
var styleCSS string

//go:embed pages.html
var pagesHTML string

var pages = template.Must(template.New("").Funcs(template.FuncMap{
	"ago": ago, "size": size, "style": func() template.CSS { return template.CSS(styleCSS) },
}).Parse(pagesHTML))

var styleHash = func() string {
	sum := sha256.Sum256([]byte(styleCSS))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}()

// sandbox is both the iframe's attribute and a CSP directive on the files
// themselves, so a page opened outside the viewer is confined as well.
// Without allow-same-origin the page has an opaque origin.
const sandbox = "allow-scripts allow-forms allow-popups allow-popups-to-escape-sandbox"

const cdns = "https://cdnjs.cloudflare.com https://cdn.jsdelivr.net https://unpkg.com"

// hostRE limits what goes from the Host header into a policy.
var hostRE = regexp.MustCompile(`^[A-Za-z0-9.\-\[\]:_]+$`)

// Handler serves the gallery, the viewer and the sandboxed files of store.
// Requests whose Host is not in hosts (names or addresses without a port,
// compared without case) are refused, against DNS rebinding.
func Handler(store *artifact.Store, hosts []string) http.Handler {
	h := &handler{store}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", h.gallery)
	mux.HandleFunc("GET /a/{slug}", h.viewer)
	mux.HandleFunc("GET /thumb/{slug}/{n}", h.thumb)
	mux.HandleFunc("GET /raw/{slug}/{n}/{path...}", h.raw)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !hostRE.MatchString(r.Host) || !slices.ContainsFunc(hosts, func(a string) bool {
			return strings.EqualFold(a, hostname(r.Host))
		}) {
			http.Error(w, "Invalid Host header", http.StatusMisdirectedRequest)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		mux.ServeHTTP(w, r)
	})
}

func hostname(host string) string {
	if name, _, err := net.SplitHostPort(host); err == nil {
		return name
	}
	return strings.Trim(host, "[]")
}

type handler struct{ store *artifact.Store }

func (h *handler) gallery(w http.ResponseWriter, r *http.Request) {
	all, warnings, err := h.store.List()
	if err != nil {
		fail(w, err)
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	type card struct {
		*artifact.Artifact
		Thumb bool
	}
	var list []card
	for _, a := range all {
		if strings.Contains(vault.Fold(a.Title+" "+a.Slug+" "+a.Source), vault.Fold(q)) {
			list = append(list, card{a, h.store.HasThumb(a.Slug, a.Live().N)})
		}
	}
	h.page(w, r, "gallery", map[string]any{"Q": q, "List": list, "Total": len(all), "Unreadable": len(warnings)})
}

func (h *handler) viewer(w http.ResponseWriter, r *http.Request) {
	a, err := h.store.Get(r.PathValue("slug"))
	if err != nil {
		fail(w, err)
		return
	}
	shown := a.Live()
	if raw := r.URL.Query().Get("v"); raw != "" {
		n, _ := strconv.Atoi(raw)
		v, ok := a.Version(n)
		if !ok {
			http.NotFound(w, r)
			return
		}
		shown = v
	}
	newestFirst := slices.Clone(a.Versions)
	slices.Reverse(newestFirst)
	h.page(w, r, "viewer", map[string]any{"A": a, "V": shown, "Old": shown.N != a.Live().N,
		"Versions": newestFirst, "Sandbox": sandbox, "Bare": r.URL.Query().Has("bare")})
}

func (h *handler) thumb(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.PathValue("n"))
	image, err := h.store.Thumb(r.PathValue("slug"), n)
	if err != nil {
		fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "image/webp")
	w.Header().Set("Content-Security-Policy", "default-src 'none'")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	w.Header().Set("Cache-Control", "private, max-age=31536000, immutable")
	w.Write(image)
}

func (h *handler) page(w http.ResponseWriter, r *http.Request, name string, data any) {
	var buf bytes.Buffer
	if err := pages.ExecuteTemplate(&buf, name, data); err != nil {
		fail(w, err)
		return
	}
	self := origins(r)
	// frame-src is what stops a page from navigating its own frame to
	// another site with data in the URL.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src "+styleHash+"; img-src "+self+"; frame-src "+self+
		"; form-action "+self+"; base-uri 'none'; frame-ancestors 'none'")
	w.Header().Set("Cache-Control", "private, no-cache")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(buf.Bytes())
}

// origins names this server in a policy. 'self' alone is not enough in a
// sandboxed document, whose own origin is opaque, and TLS may end at a proxy.
func origins(r *http.Request) string { return "'self' http://" + r.Host + " https://" + r.Host }

func (h *handler) raw(w http.ResponseWriter, r *http.Request) {
	slug, file := r.PathValue("slug"), r.PathValue("path")
	n, err := strconv.Atoi(r.PathValue("n"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if file == "" {
		file = artifact.IndexName
	}
	data, err := h.store.ReadFile(slug, n, file)
	if err != nil {
		fail(w, err)
		return
	}
	kind := contentType(file)
	// Opened on its own, a page could navigate itself away with data in the
	// URL, which only the viewer's frame-src prevents. Browsers send this
	// header over HTTPS and loopback only, so its absence proves nothing.
	w.Header().Set("Vary", "Sec-Fetch-Dest")
	if strings.HasPrefix(kind, "text/html") && r.Header.Get("Sec-Fetch-Dest") == "document" {
		http.Redirect(w, r, fmt.Sprintf("/a/%s?v=%d", slug, n), http.StatusSeeOther)
		return
	}
	self := origins(r)
	w.Header().Set("Content-Security-Policy", strings.Join([]string{
		"sandbox " + sandbox,
		"default-src 'none'",
		"script-src 'unsafe-inline' 'unsafe-eval' blob: " + self + " " + cdns,
		"style-src 'unsafe-inline' " + self + " " + cdns + " https://fonts.googleapis.com",
		"font-src data: " + self + " " + cdns + " https://fonts.gstatic.com",
		"img-src data: blob: " + self,
		"media-src data: blob: " + self,
		"worker-src blob:",
		"connect-src 'none'", "frame-src 'none'", "object-src 'none'", "form-action 'none'", "base-uri 'none'",
		"frame-ancestors " + self,
	}, "; "))
	w.Header().Set("Content-Type", kind)
	w.Header().Set("Cache-Control", "private, max-age=3600") // a cached file keeps its old policy
	w.Header().Set("ETag", fmt.Sprintf(`"%s-%d"`, slug, n))  // a version never changes
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(data))
}

// types covers what pages use, so the answer does not depend on the host's
// MIME tables.
var types = map[string]string{
	".html": "text/html", ".htm": "text/html", ".css": "text/css", ".js": "text/javascript", ".mjs": "text/javascript",
	".json": "application/json", ".csv": "text/csv", ".txt": "text/plain", ".md": "text/plain", ".map": "application/json",
	".svg": "image/svg+xml", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif",
	".webp": "image/webp", ".avif": "image/avif", ".ico": "image/x-icon", ".woff": "font/woff", ".woff2": "font/woff2",
	".ttf": "font/ttf", ".mp4": "video/mp4", ".webm": "video/webm", ".mp3": "audio/mpeg", ".wav": "audio/wav",
}

func contentType(name string) string {
	t := types[strings.ToLower(path.Ext(name))]
	if t == "" {
		return "application/octet-stream"
	}
	if strings.HasPrefix(t, "text/") || t == "application/json" {
		t = mime.FormatMediaType(t, map[string]string{"charset": "utf-8"})
	}
	return t
}

// fail answers 404 for what the store refuses and keeps anything else, which
// may name paths on disk, out of the response.
func fail(w http.ResponseWriter, err error) {
	var ve *vault.Error
	if errors.As(err, &ve) {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}
	http.Error(w, "This artifact cannot be read; memory_doctor says why", http.StatusInternalServerError)
}

func ago(t time.Time) string {
	plural := func(d time.Duration, unit time.Duration, name string) string {
		n := int(d / unit)
		if n != 1 {
			name += "s"
		}
		return fmt.Sprintf("%d %s ago", n, name)
	}
	switch d := time.Since(t); {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return plural(d, time.Minute, "minute")
	case d < 24*time.Hour:
		return plural(d, time.Hour, "hour")
	case d < 30*24*time.Hour:
		return plural(d, 24*time.Hour, "day")
	}
	return t.Format("2 Jan 2006")
}

func size(n int64) string {
	if n < 1<<20 {
		return fmt.Sprintf("%d KB", (n+1023)/1024)
	}
	return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
}
