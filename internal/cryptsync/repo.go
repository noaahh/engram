package cryptsync

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/noaahh/engram/internal/fsutil"
	"github.com/noaahh/engram/internal/gitsync"
)

// Every commit carries the same author, committer, date and message, so the
// host learns no names, clocks or time zones from them.
var neutralEnv = []string{
	"GIT_TERMINAL_PROMPT=0",
	"GIT_AUTHOR_NAME=engram", "GIT_AUTHOR_EMAIL=engram@invalid", "GIT_AUTHOR_DATE=946684800 +0000",
	"GIT_COMMITTER_NAME=engram", "GIT_COMMITTER_EMAIL=engram@invalid", "GIT_COMMITTER_DATE=946684800 +0000",
}

// repoConfig is written into the encrypted repository when it is created,
// so the user's identity, signing, hooks and merge preferences stay away
// from it.
var repoConfig = [][2]string{
	{"user.name", "engram"}, {"user.email", "engram@invalid"},
	{"commit.gpgSign", "false"}, {"tag.gpgSign", "false"}, {"push.gpgSign", "false"},
	{"core.hooksPath", os.DevNull}, {"core.excludesFile", os.DevNull}, {"core.attributesFile", os.DevNull},
	{"core.autocrlf", "false"}, {"core.safecrlf", "false"}, {"core.fsmonitor", "false"}, {"core.sparseCheckout", "false"},
	{"merge.ff", "true"}, {"merge.renames", "false"}, {"diff.renames", "false"},
}

// git runs git in the encrypted repository, with the user's environment
// minus the variables that would point it at another repository or name.
// Local commands time out after a minute; fetch and push, which may move a
// whole vault, after an hour.
func (c *Crypt) git(args ...string) (string, error) {
	timeout := time.Minute
	if args[0] == "fetch" || args[0] == "push" {
		timeout = time.Hour
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", c.dir}, args...)...)
	cmd.Env = append([]string{}, neutralEnv...)
	for _, kv := range os.Environ() {
		if !dropEnvRE.MatchString(kv) {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return stdout.String(), fmt.Errorf("git %s failed: %s", args[0], Redact(msg))
	}
	return stdout.String(), nil
}

// must runs git and stops the sync when it fails.
func (c *Crypt) must(args ...string) string {
	out, err := c.git(args...)
	check(err)
	return out
}

func (c *Crypt) gitDir() string     { return filepath.Join(c.dir, ".git") }
func (c *Crypt) markerPath() string { return filepath.Join(c.gitDir(), gitsync.MergeMarker) }
func (c *Crypt) remoteRef() string  { return "refs/remotes/" + c.cfg.GitRemote + "/" + c.branch }

func (c *Crypt) head() string {
	out, _ := c.git("rev-parse", "-q", "--verify", "HEAD^{commit}")
	return strings.TrimSpace(out)
}

// create makes the encrypted repository. Its attributes make git treat
// every file as binary, so it never merges two ciphertexts line by line.
func (c *Crypt) create(url string) {
	check(os.MkdirAll(filepath.Join(c.dir, ".git", "info"), 0o700))
	check(os.WriteFile(filepath.Join(c.gitDir(), "info", "attributes"), []byte("* -text -diff -merge -filter -ident\n"), 0o600))
	c.must("init", "-q", "--template=", "-b", c.branch)
	c.must("remote", "add", c.cfg.GitRemote, url)
	for _, kv := range repoConfig {
		c.must("config", "--local", kv[0], kv[1])
	}
}

// UnreachableError is a fetch that could not reach the remote.
type UnreachableError struct{ Msg string }

func (e *UnreachableError) Error() string {
	return "the remote cannot be reached; writes stay in the vault and go out with a later sync: " + e.Msg
}

// fetch returns the remote branch head, or "" when the remote has no branch yet.
func (c *Crypt) fetch() string {
	if _, err := c.git("fetch", "-q", c.cfg.GitRemote, "+refs/heads/"+c.branch+":"+c.remoteRef()); err != nil {
		if strings.Contains(err.Error(), "couldn't find remote ref") {
			return ""
		}
		check(&UnreachableError{Msg: err.Error()})
	}
	return strings.TrimSpace(c.must("rev-parse", "--verify", c.remoteRef()))
}

// lock takes the file lock that keeps two processes from syncing one
// encrypted repository at the same time.
func (c *Crypt) lock() func() {
	f, err := os.OpenFile(filepath.Join(c.gitDir(), "engram.lock"), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	check(err)
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { f.Close() }
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) || time.Now().After(deadline) {
			f.Close()
			check(fmt.Errorf("the encrypted repository is locked by another process: %v", err))
		}
	}
}

// index records what was last mirrored between the vault and commit Head:
// for each vault path, the SHA-256 of its plaintext and its object path.
// Retry lists objects that could not be written to the vault. It lives in
// the repository's .git folder and is never committed.
type index struct {
	Head    string           `json:"head"`
	Entries map[string]entry `json:"entries"`
	Retry   []string         `json:"retry,omitempty"`
}

type entry struct {
	Hash string `json:"hash"`
	Obj  string `json:"obj"`
}

func (c *Crypt) indexPath() string { return filepath.Join(c.gitDir(), "engram-index.json") }

func (c *Crypt) loadIndex() *index {
	idx := &index{}
	if data, err := os.ReadFile(c.indexPath()); err == nil {
		json.Unmarshal(data, idx)
	}
	if idx.Entries == nil {
		idx.Entries = map[string]entry{}
	}
	return idx
}

func (c *Crypt) saveIndex(idx *index) {
	data, _ := json.Marshal(idx)
	check(fsutil.AtomicWrite(c.indexPath(), data))
}

var (
	dropEnvRE = regexp.MustCompile(`^GIT_(DIR|WORK_TREE|INDEX_FILE|OBJECT_DIRECTORY|ALTERNATE_OBJECT_DIRECTORIES|COMMON_DIR|NAMESPACE|AUTHOR_\w+|COMMITTER_\w+|TERMINAL_PROMPT)=`)
	urlUserRE = regexp.MustCompile(`(://)[^\s/@]*@`)
	paramRE   = regexp.MustCompile(`(?i)([?&](?:access_token|private_token|token|password|key|sig)=)[^&\s'"]+`)
)

// Redact removes credentials in URLs and token parameters from git output.
func Redact(s string) string {
	return paramRE.ReplaceAllString(urlUserRE.ReplaceAllString(s, "${1}***@"), "${1}***")
}
