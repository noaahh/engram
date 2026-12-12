package main

import (
	"fmt"
	"io"
	"strconv"
	"strings"
)

// The command line follows the Python version's argparse parser: options may
// be abbreviated to any unique prefix, take their value as the next argument
// or after "=", and the serve flags work before or after the subcommand.

const (
	topUsage = `usage: engram [-h] [--version] [--http] [--host HOST] [--port PORT]
              [--vault VAULT] [--read-only]
              {serve,init,index,doctor} ...
`
	topHelp = topUsage + `
File-over-app MCP memory server for coding agents.

positional arguments:
  {serve,init,index,doctor}
    serve               Run the MCP server (default command)
    init                Create a new vault from the neutral starter template
    index               Create or refresh the qmd search index for a vault
    doctor              Print server, search, index, and git sync diagnostics

Encrypted git sync has its own commands: engram crypt --help

options:
  -h, --help            show this help message and exit
  --version             show program's version number and exit
  --http                Serve streamable HTTP instead of stdio
  --host HOST           HTTP bind host (overrides ENGRAM_MCP_HOST)
  --port PORT           HTTP port (overrides ENGRAM_MCP_PORT)
  --vault VAULT         Vault path (overrides ENGRAM_VAULT)
  --read-only           Register only read tools (overrides ENGRAM_READ_ONLY)
`
	serveUsage = `usage: engram serve [-h] [--http] [--host HOST] [--port PORT] [--vault VAULT]
                    [--read-only]
`
	serveHelp = serveUsage + `
options:
  -h, --help     show this help message and exit
  --http         Serve streamable HTTP instead of stdio
  --host HOST    HTTP bind host (overrides ENGRAM_MCP_HOST)
  --port PORT    HTTP port (overrides ENGRAM_MCP_PORT)
  --vault VAULT  Vault path (overrides ENGRAM_VAULT)
  --read-only    Register only read tools (overrides ENGRAM_READ_ONLY)
`
	initUsage = `usage: engram init [-h] [--notes-dir NOTES_DIR] [--daily-dir DAILY_DIR]
                   [--attachments-dir ATTACHMENTS_DIR]
                   [--schema-file SCHEMA_FILE] [--force]
                   directory
`
	initHelp = initUsage + `
positional arguments:
  directory             Target directory for the new vault

options:
  -h, --help            show this help message and exit
  --notes-dir NOTES_DIR
                        Canonical notes folder (default: Notes)
  --daily-dir DAILY_DIR
                        Daily log folder (default: Daily)
  --attachments-dir ATTACHMENTS_DIR
                        Attachments folder (default: Attachments)
  --schema-file SCHEMA_FILE
                        Rules filename (default: AGENTS.md)
  --force               Overwrite an existing schema file
`
	indexUsage = `usage: engram index [-h] [--vault VAULT] [--no-embed]
`
	indexHelp = indexUsage + `
options:
  -h, --help     show this help message and exit
  --vault VAULT  Vault path (overrides ENGRAM_VAULT)
  --no-embed     Skip vector embedding pass
`
	doctorUsage = `usage: engram doctor [-h] [--vault VAULT] [--fix]
`
	doctorHelp = doctorUsage + `
options:
  -h, --help     show this help message and exit
  --vault VAULT  Vault path (overrides ENGRAM_VAULT)
  --fix          Refresh index and reconcile git sync
`
)

// args is the parsed command line. Pointers distinguish "not given".
type args struct {
	command string

	http     bool
	host     *string
	port     *int
	vault    *string
	readOnly bool

	directory      string
	notesDir       string
	dailyDir       string
	attachmentsDir string
	schemaFile     string
	force          bool
	noEmbed        bool
	fix            bool
}

// exitRequest ends parsing: help and version print and exit 0, errors exit 2.
type exitRequest struct {
	code   int
	stdout string
	stderr string
}

func (e *exitRequest) Error() string { return strings.TrimSpace(e.stderr + e.stdout) }

type option struct {
	name     string
	takesArg bool
	apply    func(a *args, value string) error
}

type parser struct {
	prog, usage, help string
	options           []option
}

func usageError(p *parser, msg string) *exitRequest {
	return &exitRequest{code: 2, stderr: p.usage + p.prog + ": error: " + msg + "\n"}
}

func serveOptions() []option {
	return []option{
		{name: "--http", apply: func(a *args, _ string) error { a.http = true; return nil }},
		{name: "--host", takesArg: true, apply: func(a *args, v string) error { a.host = &v; return nil }},
		{name: "--port", takesArg: true, apply: func(a *args, v string) error {
			n, err := pyInt(v)
			if err != nil {
				return fmt.Errorf("argument --port: invalid int value: %s", pyRepr(v))
			}
			a.port = &n
			return nil
		}},
		{name: "--vault", takesArg: true, apply: func(a *args, v string) error { a.vault = &v; return nil }},
		{name: "--read-only", apply: func(a *args, _ string) error { a.readOnly = true; return nil }},
	}
}

func vaultOption() option {
	return option{name: "--vault", takesArg: true, apply: func(a *args, v string) error { a.vault = &v; return nil }}
}

func subParsers() map[string]*parser {
	return map[string]*parser{
		"serve": {prog: "engram serve", usage: serveUsage, help: serveHelp, options: serveOptions()},
		"init": {prog: "engram init", usage: initUsage, help: initHelp, options: []option{
			{name: "--notes-dir", takesArg: true, apply: func(a *args, v string) error { a.notesDir = v; return nil }},
			{name: "--daily-dir", takesArg: true, apply: func(a *args, v string) error { a.dailyDir = v; return nil }},
			{name: "--attachments-dir", takesArg: true, apply: func(a *args, v string) error { a.attachmentsDir = v; return nil }},
			{name: "--schema-file", takesArg: true, apply: func(a *args, v string) error { a.schemaFile = v; return nil }},
			{name: "--force", apply: func(a *args, _ string) error { a.force = true; return nil }},
		}},
		"index": {prog: "engram index", usage: indexUsage, help: indexHelp, options: []option{
			vaultOption(),
			{name: "--no-embed", apply: func(a *args, _ string) error { a.noEmbed = true; return nil }},
		}},
		"doctor": {prog: "engram doctor", usage: doctorUsage, help: doctorHelp, options: []option{
			vaultOption(),
			{name: "--fix", apply: func(a *args, _ string) error { a.fix = true; return nil }},
		}},
	}
}

var commandOrder = []string{"serve", "init", "index", "doctor"}

// pyInt parses like Python's int(): surrounding whitespace, a sign and
// underscores between digits are allowed.
func pyInt(s string) (int, error) {
	t := strings.TrimSpace(s)
	if strings.HasPrefix(t, "_") || strings.HasSuffix(t, "_") || strings.Contains(t, "__") {
		return 0, strconv.ErrSyntax
	}
	return strconv.Atoi(strings.ReplaceAll(t, "_", ""))
}

func pyRepr(s string) string {
	if strings.Contains(s, "'") && !strings.Contains(s, `"`) {
		return `"` + s + `"`
	}
	return "'" + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), "'", `\'`) + "'"
}

func looksNegativeNumber(s string) bool {
	_, err := strconv.ParseFloat(s, 64)
	return strings.HasPrefix(s, "-") && err == nil
}

// match finds the option a flag names, exactly or by unique prefix.
func (p *parser) match(flag string, extra ...string) (*option, string, error) {
	name := flag
	all := append([]string{"--help"}, extra...)
	for _, o := range p.options {
		all = append(all, o.name)
	}
	if name == "-h" {
		return nil, "--help", nil
	}
	if !strings.HasPrefix(name, "--") {
		return nil, "", nil
	}
	var hits []string
	for _, n := range all {
		if n == name {
			hits = []string{n}
			break
		}
		if strings.HasPrefix(n, name) {
			hits = append(hits, n)
		}
	}
	switch len(hits) {
	case 0:
		return nil, "", nil
	case 1:
	default:
		return nil, "", fmt.Errorf("ambiguous option: %s could match %s", flag, strings.Join(hits, ", "))
	}
	for i := range p.options {
		if p.options[i].name == hits[0] {
			return &p.options[i], hits[0], nil
		}
	}
	return nil, hits[0], nil
}

// parseOptions consumes tokens for one parser. It stops at the first
// positional when stopAtPositional is set, returning its index; unknown
// options and extra positionals are collected for the top-level error.
func (p *parser) parseOptions(a *args, tokens []string, positionals *[]string, stopAtPositional bool,
	extras *[]string, stdout string, extraFlags ...string) (int, *exitRequest) {
	onlyPositional := false
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if onlyPositional || tok == "-" || !strings.HasPrefix(tok, "-") || looksNegativeNumber(tok) {
			if stopAtPositional {
				return i, nil
			}
			*positionals = append(*positionals, tok)
			continue
		}
		if tok == "--" {
			onlyPositional = true
			continue
		}
		flag, value, hasValue := strings.Cut(tok, "=")
		if !strings.HasPrefix(tok, "--") {
			flag, hasValue = tok, false
		}
		opt, name, err := p.match(flag, extraFlags...)
		if err != nil {
			return 0, usageError(p, err.Error())
		}
		switch name {
		case "--help":
			return 0, &exitRequest{code: 0, stdout: p.help}
		case "--version":
			return 0, &exitRequest{code: 0, stdout: stdout}
		case "":
			*extras = append(*extras, tok)
			continue
		}
		if opt.takesArg {
			if !hasValue {
				if i+1 >= len(tokens) || (strings.HasPrefix(tokens[i+1], "-") && !looksNegativeNumber(tokens[i+1]) && tokens[i+1] != "-") {
					return 0, usageError(p, fmt.Sprintf("argument %s: expected one argument", opt.name))
				}
				i++
				value = tokens[i]
			}
		} else if hasValue {
			return 0, usageError(p, fmt.Sprintf("argument %s: ignored explicit argument %s", opt.name, pyRepr(value)))
		}
		if err := opt.apply(a, value); err != nil {
			return 0, usageError(p, err.Error())
		}
	}
	return len(tokens), nil
}

// parseArgs parses argv (without the program name).
func parseArgs(argv []string, version string) (*args, *exitRequest) {
	top := &parser{prog: "engram", usage: topUsage, help: topHelp, options: serveOptions()}
	a := &args{notesDir: "Notes", dailyDir: "Daily", attachmentsDir: "Attachments", schemaFile: "AGENTS.md"}
	var extras, positionals []string
	versionText := "engram " + version + "\n"
	stop, req := top.parseOptions(a, argv, &positionals, true, &extras, versionText, "--version")
	if req != nil {
		return nil, req
	}
	if stop < len(argv) {
		cmd := argv[stop]
		subs := subParsers()
		sub, ok := subs[cmd]
		if !ok {
			quoted := make([]string, len(commandOrder))
			for i, c := range commandOrder {
				quoted[i] = "'" + c + "'"
			}
			return nil, usageError(top, fmt.Sprintf("argument command: invalid choice: %s (choose from %s)",
				pyRepr(cmd), strings.Join(quoted, ", ")))
		}
		a.command = cmd
		var subPositionals []string
		if _, req := sub.parseOptions(a, argv[stop+1:], &subPositionals, false, &extras, versionText); req != nil {
			return nil, req
		}
		if cmd == "init" {
			if len(subPositionals) == 0 {
				return nil, usageError(sub, "the following arguments are required: directory")
			}
			a.directory = subPositionals[0]
			subPositionals = subPositionals[1:]
		}
		extras = append(extras, subPositionals...)
	}
	if len(extras) > 0 {
		return nil, usageError(top, "unrecognized arguments: "+strings.Join(extras, " "))
	}
	return a, nil
}

func writeExit(req *exitRequest, stdout, stderr io.Writer) int {
	io.WriteString(stdout, req.stdout)
	io.WriteString(stderr, req.stderr)
	return req.code
}
