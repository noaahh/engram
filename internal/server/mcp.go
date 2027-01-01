package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime/debug"
	"sort"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/noaahh/engram/internal/fsutil"
	"github.com/noaahh/engram/internal/textutil"
)

// Tool annotations, as the Python version published them.
var (
	readHints   = &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: ptr(false)}
	writeHints  = &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: ptr(true), OpenWorldHint: ptr(false)}
	repairHints = &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: ptr(false), IdempotentHint: true, OpenWorldHint: ptr(false)}
)

func ptr[T any](v T) *T { return &v }

// toolResult is the structured output every tool returns: one string.
type toolResult struct {
	Result string `json:"result"`
}

func outputSchema(name string) json.RawMessage {
	return json.RawMessage(`{"properties":{"result":{"title":"Result","type":"string"}},"required":["result"],"title":"` +
		name + `Output","type":"object"}`)
}

type (
	noArgs     struct{}
	searchArgs struct {
		Query string `json:"query"`
		Mode  string `json:"mode"`
		Limit int    `json:"limit"`
	}
	contextArgs struct {
		Query       string `json:"query"`
		TokenBudget int    `json:"token_budget"`
		MaxNotes    int    `json:"max_notes"`
	}
	getArgs struct {
		Note     string `json:"note"`
		FromLine int    `json:"from_line"`
		MaxLines int    `json:"max_lines"`
	}
	doctorArgs struct {
		Fix bool `json:"fix"`
	}
	editArgs struct {
		Note       string   `json:"note"`
		Old        *string  `json:"old"`
		New        *string  `json:"new"`
		ReplaceAll bool     `json:"replace_all"`
		Edits      []EditOp `json:"edits"`
	}
	saveArgs struct {
		Path           string  `json:"path"`
		Content        string  `json:"content"`
		ExpectedSHA256 *string `json:"expected_sha256"`
	}
	dailyArgs struct {
		Text string  `json:"text"`
		Date *string `json:"date"`
	}
	attachArgs struct {
		SourcePath string  `json:"source_path"`
		Name       *string `json:"name"`
	}
)

// addTool registers one tool with the verbatim input schema and the
// "Error executing tool" wording for failures.
func addTool[In any](s *Server, name, description string, hints *mcp.ToolAnnotations,
	run func(ctx context.Context, req *mcp.CallToolRequest, in In) (string, error)) {
	tool := &mcp.Tool{
		Name:         name,
		Description:  description,
		InputSchema:  json.RawMessage(inputSchemas[name]),
		OutputSchema: outputSchema(name),
		Annotations:  hints,
	}
	mcp.AddTool(s.MCP, tool, func(ctx context.Context, req *mcp.CallToolRequest, in In) (_ *mcp.CallToolResult, _ toolResult, err error) {
		// A tool error, like any other failure of the tool.
		defer s.recoverPanic("tool "+name, &err, func(msg string) error {
			return fmt.Errorf("Error executing tool %s: %s", name, msg)
		})
		text, err := run(ctx, req, in)
		var ask *needsInput
		if errors.As(err, &ask) {
			return &mcp.CallToolResult{InputRequests: ask.requests}, toolResult{}, nil
		}
		if err != nil {
			return nil, toolResult{}, fmt.Errorf("Error executing tool %s: %s", name, err.Error())
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}, toolResult{Result: text}, nil
	})
}

// recoverPanic, deferred in a request handler, turns a panic into an error
// for that request and logs it with its stack. The SDK does not recover
// panics, and one in a handler goroutine would end the whole server and
// every session with it.
func (s *Server) recoverPanic(what string, err *error, wrap func(msg string) error) {
	r := recover()
	if r == nil {
		return
	}
	s.Logger.Printf("panic in %s: %v\n%s", what, r, debug.Stack())
	*err = wrap(fmt.Sprintf("internal error: %v; the server log has the details", r))
}

func (s *Server) registerTools() {
	cfg := s.Config
	addTool(s, "memory_schema", fmt.Sprintf("Return %s, the vault's rules. Read before writing.", cfg.SchemaFile), readHints,
		func(context.Context, *mcp.CallToolRequest, noArgs) (string, error) { return s.MemorySchema() })
	addTool(s, "memory_context", "Task-shaped retrieval: exact and semantic hits plus linked notes, as snippets "+
		"with metadata. Empty means the vault does not cover it.", readHints,
		func(_ context.Context, _ *mcp.CallToolRequest, a contextArgs) (string, error) {
			return s.MemoryContext(a.Query, a.TokenBudget, a.MaxNotes)
		})
	addTool(s, "memory_search", "Search notes. mode: query (hybrid), search (exact names, identifiers), "+
		"vsearch (semantic). Returns paths with scores.", readHints,
		func(_ context.Context, _ *mcp.CallToolRequest, a searchArgs) (string, error) {
			return s.MemorySearch(a.Query, a.Mode, a.Limit)
		})
	addTool(s, "memory_get", "Read a note by path or title, line-numbered, with sha256 and backlinks.", readHints,
		func(_ context.Context, _ *mcp.CallToolRequest, a getArgs) (string, error) {
			return s.MemoryGet(a.Note, a.FromLine, a.MaxLines)
		})
	addTool(s, "memory_audit", "Vault health: orphans, seedlings, unresolved links, broken embeds, unlinked "+
		"attachments, recent changes.", readHints,
		func(context.Context, *mcp.CallToolRequest, noArgs) (string, error) { return s.MemoryAudit() })
	doctorHints := repairHints
	if cfg.ReadOnly {
		doctorHints = readHints
	}
	addTool(s, "memory_doctor", "Server, search backend, index, and git sync health. fix=true refreshes and repairs.", doctorHints,
		func(_ context.Context, _ *mcp.CallToolRequest, a doctorArgs) (string, error) {
			return s.MemoryDoctor(a.Fix)
		})
	if s.Artifacts != nil {
		addTool(s, "artifact_get", "Read a published web page: its URL, note, versions and files, or with file the "+
			"source, line-numbered. Find artifacts with memory_search.", readHints,
			func(_ context.Context, _ *mcp.CallToolRequest, a artifactGetArgs) (string, error) {
				return s.ArtifactGet(a)
			})
	}
	if cfg.ReadOnly {
		return
	}
	if s.Artifacts != nil {
		addTool(s, "artifact_publish", "Publish an HTML page at a stable URL and describe it in a searchable note. "+
			"Pass slug and base_version to publish a new version of an existing one. Pages run sandboxed: no network "+
			"requests, no localStorage, no ES module files; libraries only from cdnjs, jsdelivr or unpkg. "+
			"Self-contained HTML works best.", writeHints,
			func(_ context.Context, _ *mcp.CallToolRequest, a artifactPublishArgs) (string, error) {
				return s.ArtifactPublish(a)
			})
	}
	addTool(s, "memory_edit", "Replace exact text in a note: old/new for one change, or edits=[{old, new, "+
		"replace_all}] for several at once.", writeHints,
		func(_ context.Context, _ *mcp.CallToolRequest, a editArgs) (string, error) {
			return s.MemoryEdit(a.Note, a.Old, a.New, a.ReplaceAll, a.Edits)
		})
	addTool(s, "memory_save", "Create or overwrite a note. Overwriting requires expected_sha256 from memory_get.", writeHints,
		s.saveTool)
	addTool(s, "memory_append_daily", fmt.Sprintf("Append a session entry to the %s note.", cfg.DailyDir), writeHints,
		func(_ context.Context, _ *mcp.CallToolRequest, a dailyArgs) (string, error) {
			return s.MemoryAppendDaily(a.Text, a.Date)
		})
	if len(cfg.AttachRoots) > 0 {
		addTool(s, "memory_attach", fmt.Sprintf("Copy a file from an allowed folder into %s/ "+
			"and return its embed string.", cfg.AttachmentsDir), writeHints,
			func(_ context.Context, _ *mcp.CallToolRequest, a attachArgs) (string, error) {
				return s.MemoryAttach(a.SourcePath, a.Name)
			})
	}
}

var createAnywaySchema = json.RawMessage(`{"properties":{"create":{"default":false,"title":"Create","type":"boolean"}},` +
	`"title":"CreateAnyway","type":"object"}`)

// canElicit reports whether the client declared the elicitation capability:
// in the request itself on the 2026-07-28 protocol, which has no session to
// remember it, and at initialize on older ones.
func canElicit(req *mcp.CallToolRequest) bool {
	if req == nil || req.Session == nil {
		return false
	}
	caps := req.ClientCapabilities()
	return caps != nil && caps.Elicitation != nil
}

// needsInput is returned by a tool that must ask the person something
// first. The SDK sends the question as an elicitation: within the call for
// clients on older protocol versions, as an input-required result for newer
// ones, and then calls the tool again with the answer.
type needsInput struct{ requests mcp.InputRequestMap }

func (*needsInput) Error() string { return "input required" }

const createAnywayID = "create_anyway"

// saveTool asks the person before creating a note whose title is close to
// existing ones, when the client can ask, and then saves.
func (s *Server) saveTool(ctx context.Context, req *mcp.CallToolRequest, a saveArgs) (string, error) {
	// Check the path before looking at the file system, so a path that
	// leaves the vault gets the same refusal whether or not something exists
	// there, instead of a question about similar notes when nothing does.
	rel, err := s.savePath(a.Path)
	if err != nil {
		return "", err
	}
	var similar []string
	if !fsutil.Exists(s.Vault.Join(rel)) {
		similar = s.Vault.SimilarNotes(rel)
	}
	if len(similar) > 0 && canElicit(req) {
		response, answered := req.Params.InputResponses[createAnywayID]
		if !answered {
			return "", &needsInput{requests: mcp.InputRequestMap{createAnywayID: &mcp.ElicitParams{
				Message: fmt.Sprintf("Create the new note %s? Similar notes exist: %s.",
					textutil.Repr(fsutil.Stem(a.Path)), strings.Join(similar, ", ")),
				RequestedSchema: createAnywaySchema,
			}}}
		}
		answer, _ := response.(*mcp.ElicitResult)
		create := false
		if answer != nil {
			create, _ = answer.Content["create"].(bool)
		}
		if answer == nil || answer.Action != "accept" || !create {
			return "not created; extend the canonical note instead: " + wikilinks(similar), nil
		}
	}
	return s.MemorySave(a.Path, a.Content, a.ExpectedSHA256)
}

// --- resources -----------------------------------------------------------

// The SDK's AddResource rejects URIs net/url cannot parse, and the Python
// version's memory://<quoted path> puts the first path segment in the URI's
// host, where an escaped space or parenthesis is invalid to net/url. Serving
// resources/list and resources/read from engram's own table keeps the URIs
// identical for every note name.
type noteResource struct {
	uri, name, rel, path string
}

// SyncResources registers a memory:// resource for every note not yet listed.
func (s *Server) SyncResources() {
	notes := s.Vault.IterNotes()
	s.resMu.Lock()
	defer s.resMu.Unlock()
	for _, path := range notes {
		rel := s.Vault.Rel(path)
		if s.resources[rel] {
			continue
		}
		uri := "memory://" + textutil.QuotePath(rel)
		s.resourceList = append(s.resourceList, noteResource{uri: uri, name: fsutil.Stem(path), rel: rel, path: path})
		s.resourceByURI[uri] = len(s.resourceList) - 1
		s.resources[rel] = true
	}
}

// uncached is the cache hint the SDK puts on results it builds itself when
// no SetCacheable is configured: stale at once, scope "public". Results built
// here must carry it too, since a zero Cacheable sends "cacheScope": "", which
// is neither of the two values the protocol allows and which strict clients
// reject.
var uncached = mcp.Cacheable{TTLMs: 0, CacheScope: "public"}

func (s *Server) listResources() *mcp.ListResourcesResult {
	s.resMu.Lock()
	defer s.resMu.Unlock()
	out := &mcp.ListResourcesResult{Cacheable: uncached, Resources: make([]*mcp.Resource, 0, len(s.resourceList))}
	for _, r := range s.resourceList {
		out.Resources = append(out.Resources, &mcp.Resource{URI: r.uri, Name: r.name, Description: r.rel, MIMEType: "text/markdown"})
	}
	return out
}

func (s *Server) readResource(uri string) (*mcp.ReadResourceResult, error) {
	s.resMu.Lock()
	i, ok := s.resourceByURI[uri]
	var r noteResource
	if ok {
		r = s.resourceList[i]
	}
	s.resMu.Unlock()
	data, _ := json.Marshal(map[string]string{"uri": uri})
	if !ok {
		return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "Unknown resource: " + uri, Data: data}
	}
	note, err := s.Vault.ReadNote(r.path)
	if err != nil {
		return nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "Error reading resource " + uri, Data: data}
	}
	return &mcp.ReadResourceResult{Cacheable: uncached, Contents: []*mcp.ResourceContents{{
		URI: uri, MIMEType: "text/markdown", Text: textutil.DecodeReplace(note),
	}}}, nil
}

// resourceMiddleware answers resources/* from engram's table and leaves
// every other method to the SDK.
func (s *Server) resourceMiddleware(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (_ mcp.Result, err error) {
		defer s.recoverPanic(method, &err, func(msg string) error {
			return &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: msg}
		})
		switch method {
		case "resources/list":
			return s.listResources(), nil
		case "resources/templates/list":
			return &mcp.ListResourceTemplatesResult{Cacheable: uncached, ResourceTemplates: []*mcp.ResourceTemplate{}}, nil
		case "resources/read":
			r, ok := req.(*mcp.ReadResourceRequest)
			if !ok || r.Params == nil {
				return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "missing params"}
			}
			return s.readResource(r.Params.URI)
		}
		return next(ctx, method, req)
	}
}

// ResourceURIs lists the registered resource URIs, sorted.
func (s *Server) ResourceURIs() []string {
	s.resMu.Lock()
	defer s.resMu.Unlock()
	uris := make([]string, 0, len(s.resourceList))
	for _, r := range s.resourceList {
		uris = append(uris, r.uri)
	}
	sort.Strings(uris)
	return uris
}
