// Package starter scaffolds a new vault for `engram init`.
package starter

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/noaahh/engram/internal/fsutil"
)

const agentsTemplate = `# Vault Rules

This file is the authoritative guide for coding agents reading and writing this
memory vault. Edit it to reflect your domain, vocabulary, and team conventions.
Agents receive this file verbatim from ` + "`" + `memory_schema` + "`" + `.

## Layout

- ` + "`" + `{{NOTES}}/` + "`" + `: Canonical concept, project, system, and decision notes. One
  clear topic per note. Keep each note updated to current truth instead of
  stacking chronological corrections at the bottom.
- ` + "`" + `{{DAILY}}/` + "`" + `: Short dated session logs (` + "`" + `YYYY-MM-DD.md` + "`" + `) written through
  ` + "`" + `memory_append_daily` + "`" + `. Low authority; link to the canonical note for details.
- ` + "`" + `{{ATTACH}}/` + "`" + `: Non-markdown files (diagrams, screenshots, CSVs, PDFs)
  added through ` + "`" + `memory_attach` + "`" + ` and embedded with ` + "`" + `![[filename]]` + "`" + `.

## Frontmatter

Every note in ` + "`" + `{{NOTES}}/` + "`" + ` must begin with a YAML frontmatter block, for
example:

` + "`" + `` + "`" + `` + "`" + `yaml
---
created: 2026-01-01
status: active
confidence: high
tags:
  - architecture
categories:
  - "[[Home]]"
---
` + "`" + `` + "`" + `` + "`" + `

Notes in ` + "`" + `{{NOTES}}/` + "`" + ` must also be connected to the graph through at least
one inline ` + "`" + `[[wikilink]]` + "`" + `, a ` + "`" + `categories` + "`" + ` entry, or an ` + "`" + `up` + "`" + ` parent field.

## Reading

1. Start with ` + "`" + `memory_context` + "`" + ` when working on a named project, system, or
   decision.
2. Read relevant hits in full with ` + "`" + `memory_get` + "`" + ` (which returns line numbers,
   backlinks, and the current ` + "`" + `sha256` + "`" + `).
3. Follow high-signal wikilinks until you have enough context, then stop.

## Writing

1. Search first with ` + "`" + `memory_search` + "`" + ` or ` + "`" + `memory_context` + "`" + ` so you extend existing
   notes instead of creating duplicates.
2. Prefer ` + "`" + `memory_edit` + "`" + ` for targeted changes to an existing note.
3. Use ` + "`" + `memory_save` + "`" + ` for new notes or full rewrites. Overwriting an existing
   note requires passing the ` + "`" + `sha256` + "`" + ` returned by ` + "`" + `memory_get` + "`" + `.
4. Log significant changes in ` + "`" + `{{DAILY}}/` + "`" + ` with ` + "`" + `memory_append_daily` + "`" + `,
   linking the affected notes with ` + "`" + `[[Title]]` + "`" + `.
5. Never store credentials, tokens, private keys, or secrets in the vault.

## Linking and style

- Link concepts inline with ` + "`" + `[[Note Title]]` + "`" + ` rather than adding trailing
  "Related" or "See also" link sections.
- Keep notes concise, concrete, and scannable.
- Use ` + "`" + `memory_audit` + "`" + ` periodically to catch orphans, unresolved links, broken
  embeds, and unreferenced attachments.
`

// RenderAgentsMD returns the neutral, customizable AGENTS.md for a new vault.
func RenderAgentsMD(notesDir, dailyDir, attachmentsDir string) string {
	return strings.NewReplacer("{{NOTES}}", notesDir, "{{DAILY}}", dailyDir, "{{ATTACH}}", attachmentsDir).Replace(agentsTemplate)
}

// Options are the folders and rules file of a new vault.
type Options struct {
	NotesDir, DailyDir, AttachmentsDir, SchemaFile string
	Force                                          bool
}

// DefaultOptions are the `engram init` defaults.
func DefaultOptions() Options {
	return Options{NotesDir: "Notes", DailyDir: "Daily", AttachmentsDir: "Attachments", SchemaFile: "AGENTS.md"}
}

// ExistsError means the rules file is already there and Force was not set.
type ExistsError struct{ Path string }

func (e *ExistsError) Error() string {
	return fmt.Sprintf("%s already exists; pass --force to overwrite", e.Path)
}

// InitVault creates the vault directory with its folders and rules file and
// returns the resolved vault path and the paths it created.
func InitVault(target string, o Options) (string, []string, error) {
	vault := fsutil.Resolve(fsutil.ExpandUser(target))
	var created []string
	if err := os.MkdirAll(vault, 0o777); err != nil {
		return vault, nil, err
	}
	for _, folder := range []string{o.NotesDir, o.DailyDir, o.AttachmentsDir} {
		path := filepath.Join(vault, folder)
		if !fsutil.Exists(path) {
			if err := os.MkdirAll(path, 0o777); err != nil {
				return vault, created, err
			}
			created = append(created, path)
		}
	}
	schemaPath := filepath.Join(vault, o.SchemaFile)
	if fsutil.Exists(schemaPath) && !o.Force {
		return vault, created, &ExistsError{Path: schemaPath}
	}
	if err := os.MkdirAll(filepath.Dir(schemaPath), 0o777); err != nil {
		return vault, created, err
	}
	if err := os.WriteFile(schemaPath, []byte(RenderAgentsMD(o.NotesDir, o.DailyDir, o.AttachmentsDir)), 0o666); err != nil {
		return vault, created, err
	}
	created = append(created, schemaPath)
	return vault, created, nil
}
