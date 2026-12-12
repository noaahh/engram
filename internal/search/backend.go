package search

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/noaahh/engram/internal/config"
	"github.com/noaahh/engram/internal/fsutil"
	"github.com/noaahh/engram/internal/textutil"
)

// ValueError is a request the search layer refuses, as opposed to a backend failure.
type ValueError struct{ Msg string }

func (e *ValueError) Error() string { return e.Msg }

var errModeInvalid = &ValueError{Msg: "mode must be query, search, or vsearch"}

func fields(s string) []string { return textutil.Fields(s) }

var leadingDashes = regexp.MustCompile(`^[` + textutil.SpaceClass + `-]+`)

// cliQueryArg makes a query safe to pass as a positional argument to the qmd CLI.
//
// qmd 2.8.3 documents no `--` end-of-options marker, so a query that starts
// with a dash (say "--force-with-lease") would be read as an option. Leading
// dashes and whitespace are dropped instead; a leading dash cannot have worked
// as search text through the CLI anyway.
func cliQueryArg(query string) (string, error) {
	cleaned := leadingDashes.ReplaceAllString(query, "")
	if textutil.Strip(cleaned) == "" {
		return "", &ValueError{Msg: "query is empty once leading dashes are removed"}
	}
	return cleaned, nil
}

// runResult is a finished command.
type runResult struct {
	stdout, stderr string
	code           int
	err            error // set when the process could not run or timed out
	timedOut       bool
	notFound       bool
}

// run executes argv with env and a timeout, capturing output. A timed-out
// process is killed, as subprocess.run(timeout=...) does.
func run(argv []string, env []string, timeout time.Duration) runResult {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = env
	cmd.WaitDelay = time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	res := runResult{stdout: stdout.String(), stderr: stderr.String()}
	switch {
	case ctx.Err() != nil:
		res.timedOut = true
		res.err = ctx.Err()
	case err == nil:
	case cmd.ProcessState != nil:
		res.code = cmd.ProcessState.ExitCode()
	case errors.Is(err, exec.ErrNotFound) || isNotExist(err):
		res.notFound = true
		res.err = err
	default:
		res.err = err
	}
	return res
}

func isNotExist(err error) bool { return errors.Is(err, fs.ErrNotExist) }

func lastErrorLine(r runResult) string {
	return textutil.LastLine("unknown error", r.stderr, r.stdout)
}

// CLIClient runs a short-lived qmd process per query.
type CLIClient struct{ cfg *config.Config }

// Command is the qmd argv for args.
func (c *CLIClient) Command(args ...string) []string {
	return append([]string{c.cfg.QmdBin, "--index", c.cfg.QmdIndex}, args...)
}

func (c *CLIClient) run(args []string) (string, error) {
	r := run(c.Command(args...), c.cfg.QmdEnv(), seconds(c.cfg.QmdTimeout))
	joined := strings.Join(args, " ")
	switch {
	case r.notFound:
		return "", backendErrorf("qmd binary not found: %s", c.cfg.QmdBin)
	case r.timedOut:
		return "", backendErrorf("qmd %s timed out", joined)
	case r.err != nil:
		return "", backendErrorf("qmd %s failed: %v", joined, r.err)
	case r.code != 0:
		return "", backendErrorf("qmd %s failed: %s", joined, lastErrorLine(r))
	}
	return r.stdout, nil
}

// Search runs `qmd <mode> <query> ... --files` and parses its CSV output.
func (c *CLIClient) Search(query string, o SearchOptions) ([]Hit, error) {
	if o.Mode != "query" && o.Mode != "search" && o.Mode != "vsearch" {
		return nil, errModeInvalid
	}
	var extra []string
	if o.Mode == "query" {
		if o.Rerank {
			extra = []string{"-C", strconv.Itoa(o.CandidateLimit)}
		} else {
			extra = []string{"--no-rerank"}
		}
	}
	q, err := cliQueryArg(query)
	if err != nil {
		return nil, err
	}
	args := append([]string{o.Mode, q, "-c", o.Collection, "-n", strconv.Itoa(o.Limit), "--files"}, extra...)
	out, err := c.run(args)
	if err != nil {
		return nil, err
	}
	r := csv.NewReader(strings.NewReader(out))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	var hits []Hit
	for {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			continue
		}
		if len(row) < 3 {
			continue
		}
		score, perr := strconv.ParseFloat(strings.TrimSpace(row[1]), 64)
		if perr != nil {
			score = 0
		}
		hits = append(hits, Hit{DocID: strings.TrimSpace(row[0]), Score: score, Path: strings.TrimSpace(row[2])})
	}
	return hits, nil
}

// Backend selects qmd HTTP (external or supervised) with transparent CLI
// fallback, and manages index updates and debounced embeddings.
type Backend struct {
	cfg        *config.Config
	CLI        *CLIClient
	External   *HTTPClient
	Supervisor *Supervisor

	stateMu       sync.Mutex
	activeBackend string
	lastHTTPError string

	indexMu       sync.Mutex
	updateOK      bool
	embedPending  bool
	embedError    string
	embeddedAt    string
	embedTimer    *time.Timer
	embedSequence int
	stopped       bool // set by Stop; no embedding runs after it
}

// NewBackend returns a backend for cfg. Nothing is started until Start.
func NewBackend(cfg *config.Config) *Backend {
	b := &Backend{cfg: cfg, CLI: &CLIClient{cfg: cfg}, updateOK: true}
	if cfg.QmdURL != "" && cfg.QmdBackend != "cli" {
		b.External = NewHTTPClient(cfg.QmdURL, seconds(cfg.QmdTimeout))
	}
	if cfg.QmdBackend != "cli" && cfg.QmdURL == "" {
		b.Supervisor = NewSupervisor(cfg)
	}
	switch {
	case cfg.QmdBackend == "cli":
		b.activeBackend = "cli"
	case b.External != nil:
		b.activeBackend = "http (external)"
	default:
		b.activeBackend = "http (supervised)"
	}
	return b
}

// Start starts the supervised qmd if there is one.
func (b *Backend) Start(wait bool) {
	if b.Supervisor != nil {
		b.Supervisor.Start(wait)
	}
}

// StopSupervised stops only the supervised qmd. It is the step that must
// happen first when the process is told to stop.
func (b *Backend) StopSupervised() {
	if b.Supervisor != nil {
		b.Supervisor.Stop()
	}
}

// Stop cancels a pending embedding and stops the supervised qmd. Embeddings
// scheduled after it are not run.
func (b *Backend) Stop() {
	b.indexMu.Lock()
	b.stopped = true
	if b.embedTimer != nil {
		b.embedTimer.Stop()
		b.embedTimer = nil
		b.embedSequence++
		b.embedPending = false
	}
	b.indexMu.Unlock()
	b.StopSupervised()
}

func (b *Backend) options(mode string, limit int) SearchOptions {
	return SearchOptions{
		Mode: mode, Collection: b.cfg.QmdCollection, Limit: limit,
		Rerank: b.cfg.QmdRerank, CandidateLimit: b.cfg.QmdRerankCandidates,
	}
}

func (b *Backend) setState(active string, lastErr *string) {
	b.stateMu.Lock()
	defer b.stateMu.Unlock()
	if active != "" {
		b.activeBackend = active
	}
	if lastErr != nil {
		b.lastHTTPError = *lastErr
	}
}

var empty = ""

func (b *Backend) tryHTTPSearch(query, mode string, limit int) ([]Hit, bool, error) {
	if b.External != nil {
		hits, err := b.External.Search(context.Background(), query, b.options(mode, limit))
		if err != nil {
			if !isHTTPError(err) {
				return nil, false, err
			}
			msg := err.Error()
			b.setState("", &msg)
			return nil, false, nil
		}
		b.setState("http (external)", &empty)
		return hits, true, nil
	}
	if b.Supervisor != nil {
		client := b.Supervisor.EnsureReady(0, false)
		if client == nil {
			msg := b.Supervisor.LastError()
			if msg == "" {
				msg = "qmd HTTP supervisor not ready"
			}
			b.setState("", &msg)
			return nil, false, nil
		}
		hits, err := client.Search(context.Background(), query, b.options(mode, limit))
		if err != nil {
			if !isHTTPError(err) {
				return nil, false, err
			}
			msg := err.Error()
			b.Supervisor.MarkUnhealthy(msg)
			b.setState("", &msg)
			return nil, false, nil
		}
		b.setState("http (supervised)", &empty)
		return hits, true, nil
	}
	return nil, false, nil
}

func isHTTPError(err error) bool {
	var h *httpError
	return errors.As(err, &h)
}

// Search runs a query through HTTP when available and the CLI otherwise.
func (b *Backend) Search(query, mode string, limit int) ([]Hit, error) {
	if mode != "query" && mode != "search" && mode != "vsearch" {
		return nil, errModeInvalid
	}
	if b.cfg.QmdBackend != "cli" {
		hits, ok, err := b.tryHTTPSearch(query, mode, limit)
		if err != nil {
			return nil, err
		}
		if ok {
			return hits, nil
		}
		if b.cfg.QmdBackend == "http" {
			b.stateMu.Lock()
			reason := b.lastHTTPError
			b.stateMu.Unlock()
			if reason == "" {
				reason = "unavailable"
			}
			return nil, backendErrorf("qmd HTTP backend unavailable: %s", reason)
		}
		b.setState("cli (fallback)", nil)
	} else {
		b.setState("cli", nil)
	}
	return b.CLI.Search(query, b.options(mode, limit))
}

func (b *Backend) runEmbed(seq int) {
	r := run(b.CLI.Command("embed"), b.cfg.QmdEnv(), 1800*time.Second)
	ok := r.err == nil && r.code == 0
	errMsg := ""
	if !ok {
		switch {
		case r.timedOut:
			errMsg = "timed out after 1800 seconds"
		case r.err != nil:
			errMsg = r.err.Error()
		default:
			errMsg = lastErrorLine(r)
		}
	}
	b.indexMu.Lock()
	defer b.indexMu.Unlock()
	if seq != b.embedSequence {
		// A newer embedding was scheduled meanwhile; it owns the state.
		return
	}
	b.embedPending = false
	b.embedError = errMsg
	if ok {
		b.embeddedAt = time.Now().Format("2006-01-02 15:04")
	}
}

// ScheduleEmbed (re)starts the debounce timer for an embedding pass.
func (b *Backend) ScheduleEmbed() {
	b.indexMu.Lock()
	defer b.indexMu.Unlock()
	if b.stopped {
		return
	}
	if b.embedTimer != nil {
		b.embedTimer.Stop()
	}
	b.embedSequence++
	seq := b.embedSequence
	b.embedPending = true
	b.embedTimer = time.AfterFunc(seconds(b.cfg.EmbedDebounce), func() { b.runEmbed(seq) })
}

// RunEmbedNowAsync starts an embedding pass at once in the background.
func (b *Backend) RunEmbedNowAsync() {
	b.indexMu.Lock()
	if b.stopped {
		b.indexMu.Unlock()
		return
	}
	if b.embedTimer != nil {
		b.embedTimer.Stop()
		b.embedTimer = nil
	}
	b.embedSequence++
	seq := b.embedSequence
	b.embedPending = true
	b.indexMu.Unlock()
	go b.runEmbed(seq)
}

// UpdateIndex runs `qmd update`.
func (b *Backend) UpdateIndex() (bool, string) {
	r := run(b.CLI.Command("update"), b.cfg.QmdEnv(), 300*time.Second)
	if r.err != nil {
		b.indexMu.Lock()
		b.updateOK = false
		b.indexMu.Unlock()
		if r.timedOut {
			return false, "timed out after 300 seconds"
		}
		return false, r.err.Error()
	}
	ok := r.code == 0
	b.indexMu.Lock()
	b.updateOK = ok
	b.indexMu.Unlock()
	if ok {
		return true, ""
	}
	return false, lastErrorLine(r)
}

// ReindexAfterWrite refreshes the lexical index and schedules an embedding.
func (b *Backend) ReindexAfterWrite() string {
	if ok, _ := b.UpdateIndex(); !ok {
		return "WARNING: qmd update failed, search may be stale"
	}
	b.ScheduleEmbed()
	return "qmd reindexed"
}

// DoctorLines reports backend and index health; with fix it refreshes them.
func (b *Backend) DoctorLines(fix bool) []string {
	var lines []string
	if fix {
		ok, errMsg := b.UpdateIndex()
		if ok {
			lines = append(lines, "lexical index refreshed")
		} else {
			lines = append(lines, "WARNING: qmd update failed: "+errMsg)
		}
		b.RunEmbedNowAsync()
		lines = append(lines, "embedding refresh started")
		if b.Supervisor != nil && b.Supervisor.State() != "running" {
			b.Supervisor.EnsureReady(0, true)
		}
	}

	binary := ResolveBinary(b.cfg.QmdBin)
	if binary == "" {
		binary = b.cfg.QmdBin + " NOT FOUND"
	}
	model := "default"
	if b.cfg.QmdEmbedModel != "" {
		parts := strings.Split(b.cfg.QmdEmbedModel, "/")
		model = parts[len(parts)-1]
	}
	rerank := "off"
	if b.cfg.QmdRerank {
		rerank = fmt.Sprintf("on (candidates=%d)", b.cfg.QmdRerankCandidates)
	}
	lines = append(lines, fmt.Sprintf("qmd: index %s, collection %s, model %s, rerank %s, binary %s",
		b.cfg.QmdIndex, b.cfg.QmdCollection, model, rerank, binary))

	summary := b.probeHTTPHealth()
	b.stateMu.Lock()
	active, lastErr := b.activeBackend, b.lastHTTPError
	b.stateMu.Unlock()
	backendLine := fmt.Sprintf("search backend: mode=%s, active=%s", b.cfg.QmdBackend, active)
	if summary != "" {
		backendLine += " (" + summary + ")"
	}
	if lastErr != "" && strings.Contains(active, "fallback") {
		backendLine += "; last HTTP error: " + lastErr
	}
	lines = append(lines, backendLine)

	b.indexMu.Lock()
	var emb string
	switch {
	case b.embedPending:
		emb = "refresh pending"
	case b.embedError != "":
		emb = "WARNING: last refresh failed: " + b.embedError
	case b.embeddedAt != "":
		emb = "refreshed " + b.embeddedAt
	default:
		emb = "not refreshed by this process yet (memory_doctor with fix=true refreshes it)"
	}
	updateOK := "True"
	if !b.updateOK {
		updateOK = "False"
	}
	lines = append(lines, fmt.Sprintf("lexical index ok: %s; embeddings: %s", updateOK, emb))
	b.indexMu.Unlock()
	return lines
}

func (b *Backend) probeHTTPHealth() string {
	if b.cfg.QmdBackend == "cli" {
		return "CLI only"
	}
	var client *HTTPClient
	extra := ""
	if b.External != nil {
		client = b.External
		extra = "url=" + client.URL
	} else if b.Supervisor != nil {
		state := b.Supervisor.State()
		url := b.Supervisor.URL()
		if url == "" {
			url = "unassigned"
		}
		extra = fmt.Sprintf("url=%s, state=%s", url, state)
		if pid := b.Supervisor.PID(); pid != 0 {
			extra += fmt.Sprintf(", pid=%d", pid)
		}
		if r := b.Supervisor.Restarts(); r != 0 {
			extra += fmt.Sprintf(", restarts=%d", r)
		}
		if state == "running" {
			client = NewHTTPClient(url, 5*time.Second)
		} else {
			if e := b.Supervisor.LastError(); e != "" {
				return extra + ", error=" + e
			}
			return extra
		}
	}
	if client == nil {
		return extra
	}
	status, err := client.Status(context.Background(), 5*time.Second)
	if err != nil {
		msg := err.Error()
		b.stateMu.Lock()
		b.lastHTTPError = msg
		if b.cfg.QmdBackend == "auto" {
			b.activeBackend = "cli (fallback)"
		}
		b.stateMu.Unlock()
		return extra + ", unhealthy: " + msg
	}
	b.stateMu.Lock()
	b.lastHTTPError = ""
	if b.External != nil {
		b.activeBackend = "http (external)"
	} else {
		b.activeBackend = "http (supervised)"
	}
	b.stateMu.Unlock()
	if docs, ok := status["totalDocuments"]; ok && docs != nil {
		return fmt.Sprintf("%s, healthy, docs=%s, needs_embedding=%s", extra, pyJSON(docs), pyJSON(status["needsEmbedding"]))
	}
	return extra + ", healthy"
}

// pyJSON renders a decoded JSON value as Python's str() would.
func pyJSON(v any) string {
	switch t := v.(type) {
	case nil:
		return "None"
	case bool:
		if t {
			return "True"
		}
		return "False"
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return textutil.FloatRepr(t)
	case string:
		return t
	}
	return fmt.Sprint(v)
}

// BuildIndex creates or refreshes the configured qmd index, collection,
// contexts and embeddings, returning progress lines.
func BuildIndex(cfg *config.Config, embed bool) ([]string, error) {
	binary := ResolveBinary(cfg.QmdBin)
	if binary == "" {
		return nil, fmt.Errorf("qmd binary not found: %s", cfg.QmdBin)
	}
	if !fsutil.IsDir(cfg.Vault) {
		return nil, fmt.Errorf("vault not found at %s", cfg.Vault)
	}
	env := cfg.QmdEnv()
	var messages []string
	runQmd := func(check bool, timeout time.Duration, args ...string) (runResult, error) {
		r := run(append([]string{binary, "--index", cfg.QmdIndex}, args...), env, timeout)
		if r.timedOut {
			return r, fmt.Errorf("qmd %s timed out", strings.Join(args, " "))
		}
		if r.err != nil {
			return r, fmt.Errorf("qmd %s failed: %v", strings.Join(args, " "), r.err)
		}
		if check && r.code != 0 {
			return r, fmt.Errorf("qmd %s failed: %s", strings.Join(args, " "), lastErrorLine(r))
		}
		return r, nil
	}

	listed, _ := runQmd(false, 30*time.Second, "collection", "list")
	exists := false
	for _, line := range textutil.Splitlines(listed.stdout) {
		if strings.HasPrefix(line, cfg.QmdCollection+" (") {
			exists = true
		}
	}
	if !exists {
		if _, err := runQmd(true, 1800*time.Second, "collection", "add", cfg.Vault, "--name", cfg.QmdCollection, "--mask", "**/*.md"); err != nil {
			return nil, err
		}
		messages = append(messages, fmt.Sprintf("created collection %s in index %s", textutil.Repr(cfg.QmdCollection), textutil.Repr(cfg.QmdIndex)))
	} else {
		messages = append(messages, fmt.Sprintf("collection %s already exists in index %s", textutil.Repr(cfg.QmdCollection), textutil.Repr(cfg.QmdIndex)))
	}

	contexts := [][2]string{
		{"", "Agent memory vault of plain markdown notes"},
		{cfg.NotesDir, "Canonical notes, one topic each: decisions with rationale, architecture, gotchas, conventions"},
		{cfg.DailyDir, "Daily session logs: low authority, follow links to the canonical notes"},
	}
	for _, c := range contexts {
		uri := "qmd://" + cfg.QmdCollection
		if c[0] != "" {
			uri += "/" + c[0]
		}
		runQmd(false, 30*time.Second, "context", "add", uri, c[1])
	}
	if _, err := runQmd(true, 300*time.Second, "update"); err != nil {
		return nil, err
	}
	messages = append(messages, "lexical index updated")
	if embed {
		if _, err := runQmd(true, 1800*time.Second, "embed"); err != nil {
			return nil, err
		}
		messages = append(messages, "embeddings updated")
	}
	return messages, nil
}
