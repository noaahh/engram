package server

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// previewTimeout bounds one page, which may never finish loading.
const previewTimeout = 30 * time.Second

// startPreviews draws the live version of every artifact that has no preview
// yet, now and after each publish, one at a time. It returns a function that
// stops the work and waits for it, and may be called twice.
func (s *Server) startPreviews(addr net.Addr) (stop func()) {
	if s.Config.ArtifactsBrowser == "" || s.Config.ReadOnly {
		return func() {}
	}
	host, port, _ := net.SplitHostPort(addr.String())
	switch ip := net.ParseIP(host); {
	case ip == nil || ip.IsUnspecified() && ip.To4() != nil:
		host = "127.0.0.1"
	case ip.IsUnspecified():
		host = "::1"
	}
	base := "http://" + net.JoinHostPort(host, port)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		failed := map[string]bool{} // tried once per run of the server
		for {
			list, _, err := s.Artifacts.List()
			if err != nil {
				s.Logger.Printf("previews: %v", err)
			}
			for _, a := range list {
				n := a.Live().N
				key := fmt.Sprintf("%s/%d", a.Slug, n)
				if ctx.Err() != nil || failed[key] || s.Artifacts.HasThumb(a.Slug, n) {
					continue
				}
				// Through the viewer, whose policy keeps the page from
				// navigating away, without the viewer's own bar.
				image, err := s.drawPreview(ctx, fmt.Sprintf("%s/a/%s?v=%d&bare", base, a.Slug, n))
				if err == nil {
					err = s.Artifacts.SaveThumb(a.Slug, n, image)
				}
				if err != nil && ctx.Err() == nil {
					failed[key] = true
					s.Logger.Printf("no preview for %s: %v", key, err)
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-s.previewDue:
			}
		}
	}()
	return func() { cancel(); <-done }
}

func (s *Server) drawPreview(ctx context.Context, url string) ([]byte, error) {
	tmp, err := os.MkdirTemp("", "engram-preview-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	ctx, cancel := context.WithTimeout(ctx, previewTimeout)
	defer cancel()
	out := filepath.Join(tmp, "preview.webp")
	// Chromium takes the format from the file name. A 1200x900 page drawn at half size: 600x450, sharp on a phone.
	cmd := exec.CommandContext(ctx, s.Config.ArtifactsBrowser, "--headless=new", "--disable-gpu", "--hide-scrollbars",
		"--mute-audio", "--no-first-run", "--user-data-dir="+filepath.Join(tmp, "profile"),
		"--window-size=1200,900", "--force-device-scale-factor=0.5", "--virtual-time-budget=5000", "--screenshot="+out, url)
	// The browser starts helpers of its own, so a timeout has to end the group.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	return os.ReadFile(out)
}
