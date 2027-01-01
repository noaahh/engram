package config

import (
	"strings"
	"testing"
)

func TestArtifactSettings(t *testing.T) {
	vault, dir := t.TempDir(), t.TempDir()
	load := func(kv ...string) (*Config, error) {
		env := map[string]string{"ENGRAM_VAULT": vault, "ENGRAM_ARTIFACTS_DIR": dir, "ENGRAM_MCP_TRANSPORT": "http"}
		for i := 0; i < len(kv); i += 2 {
			env[kv[i]] = kv[i+1]
		}
		return Load(FromMap(env), Overrides{})
	}
	c, err := load()
	if err != nil || !c.ArtifactsEnabled() || c.ArtifactsURL != "http://127.0.0.1:8768" {
		t.Fatalf("%+v %v", c, err)
	}
	if c, err = load("ENGRAM_ARTIFACTS_URL", "https://box.ts.net:8768/"); err != nil || c.ArtifactsURL != "https://box.ts.net:8768" {
		t.Fatalf("%+v %v", c, err)
	}
	if _, err = load("ENGRAM_ARTIFACTS_HOST", "0.0.0.0", "ENGRAM_ALLOW_REMOTE", "1", "ENGRAM_ARTIFACTS_URL", "http://box:8768"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		want string
		kv   []string
	}{
		{"absolute path", []string{"ENGRAM_ARTIFACTS_DIR", "pages"}},
		{"outside the vault", []string{"ENGRAM_ARTIFACTS_DIR", vault + "/pages"}},
		{"outside the vault", []string{"ENGRAM_ARTIFACTS_DIR", "/"}},
		{"must be like", []string{"ENGRAM_ARTIFACTS_URL", "https://box/path"}},
		{"must be like", []string{"ENGRAM_ARTIFACTS_URL", "https://me@box"}},
		{"must be like", []string{"ENGRAM_ARTIFACTS_URL", "box"}},
		{"non-loopback", []string{"ENGRAM_ARTIFACTS_HOST", "0.0.0.0"}},
		{"non-loopback", []string{"ENGRAM_ARTIFACTS_HOST", "0.0.0.0", "ENGRAM_ALLOW_REMOTE", "1"}},
		{"must be like", []string{"ENGRAM_ARTIFACTS_URL", "https://box:"}},
		{"must be like", []string{"ENGRAM_ARTIFACTS_URL", "https://box:99999"}},
		{"ENGRAM_SKIP_DIRS", []string{"ENGRAM_SKIP_DIRS", "artifacts"}},
	} {
		if _, err := load(c.kv...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: expected %q, got %v", c.kv, c.want, err)
		}
	}
}
