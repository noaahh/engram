package vault

import (
	"regexp"
	"sort"
	"strings"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"

	"github.com/noaahh/engram/internal/fsutil"
	"github.com/noaahh/engram/internal/textutil"
)

// An embed (![[x]]) renders a file; a wikilink ([[x]]) is a connection in the
// knowledge graph. Keeping them separate lets the orphan check stay accurate
// and lets memory_audit distinguish broken embeds from unwritten notes.
var (
	embedRE          = regexp.MustCompile(`!\[\[([^\]|#]+)`)
	codeFenceRE      = regexp.MustCompile("(?ms)^```.*?^```")
	inlineCodeRE     = regexp.MustCompile("`[^`\n]*`")
	forbiddenHeading = regexp.MustCompile(`(?im)^#+[` + textutil.SpaceClass + `]*(related( (notes|concepts))?|references|see also|sources)[` + textutil.SpaceClass + `]*$`)
)

// AttachmentSuffixes are the file types memory_attach accepts.
var AttachmentSuffixes = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true,
	".svg": true, ".pdf": true, ".csv": true, ".json": true, ".txt": true,
}

// AllowedSuffixList is the sorted, space-separated list used in messages.
func AllowedSuffixList() string {
	list := make([]string, 0, len(AttachmentSuffixes))
	for s := range AttachmentSuffixes {
		list = append(list, s)
	}
	sort.Strings(list)
	return strings.Join(list, " ")
}

// wikilinkTargets returns the target of every [[...]] in s that is not an
// embed, the way the pattern (?<!!)\[\[([^\]|#]+) finds them: a target runs
// up to the first ], | or # and is at least one character long.
//
// It looks for "[[" directly rather than running a regular expression from
// each candidate, so a rejected candidate costs nothing: rescanning to the
// end of the text after every "![[" made the old version quadratic.
func wikilinkTargets(s string) []string {
	var out []string
	pos := 0
	for {
		i := strings.Index(s[pos:], "[[")
		if i < 0 {
			return out
		}
		start := pos + i
		if start > 0 && s[start-1] == '!' {
			pos = start + 1
			continue
		}
		body := s[start+2:]
		end := strings.IndexAny(body, "]|#")
		if end < 0 {
			end = len(body)
		}
		if end == 0 {
			pos = start + 1
			continue
		}
		out = append(out, body[:end])
		pos = start + 2 + end
	}
}

// StripCode drops fenced blocks and inline code so syntax examples do not count as links.
func StripCode(text string) string {
	text = codeFenceRE.ReplaceAllString(text, "")
	return inlineCodeRE.ReplaceAllString(text, "")
}

// Outlinks returns outgoing wikilink targets, excluding embeds and code, sorted.
func Outlinks(text string) []string {
	return uniqueStripped(wikilinkTargets(StripCode(text)))
}

// Embeds returns embedded file targets, excluding code, sorted.
func Embeds(text string) []string {
	var raw []string
	for _, m := range embedRE.FindAllStringSubmatch(StripCode(text), -1) {
		raw = append(raw, m[1])
	}
	return uniqueStripped(raw)
}

func uniqueStripped(items []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, item := range items {
		s := textutil.Strip(item)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// StyleWarnings are non-fatal style findings for note prose.
func StyleWarnings(fragment string) []string {
	var warnings []string
	if forbiddenHeading.MatchString(fragment) {
		warnings = append(warnings, "forbidden section (Related/References/See also/Sources); link inline instead")
	}
	if strings.Contains(fragment, "**") {
		warnings = append(warnings, "bold formatting found; prefer plain prose or headings")
	}
	if strings.Contains(fragment, "—") {
		warnings = append(warnings, "em-dash found; use a plain hyphen or rewrite")
	}
	return warnings
}

var nonSlug = regexp.MustCompile(`[^a-z0-9]+`)

// AttachmentName normalises an attachment filename: lowercase, hyphens, allowed suffix.
func AttachmentName(raw string) (string, error) {
	suffix := strings.ToLower(fsutil.Suffix(raw))
	if !AttachmentSuffixes[suffix] {
		label := suffix
		if label == "" {
			label = "no suffix"
		}
		return "", Errorf("%s is not an attachment type; allowed: %s", label, AllowedSuffixList())
	}
	slug := strings.Trim(nonSlug.ReplaceAllString(strings.ToLower(fsutil.Stem(raw)), "-"), "-")
	if slug == "" {
		return "", Errorf("attachment name is empty once normalized; pass an explicit name")
	}
	return slug + suffix, nil
}

// QmdNorm normalises a vault-relative path the way qmd normalises document paths.
func QmdNorm(rel string) string {
	return strings.ReplaceAll(strings.ToLower(rel), " ", "-")
}

var folder = cases.Fold()

// Fold is the comparison key for path parts: NFC-normalised and case-folded.
// macOS volumes match names case- and normalisation-insensitively, so guards
// that compare folder names must do the same or a differently cased or
// decomposed spelling walks past them.
func Fold(name string) string {
	return folder.String(norm.NFC.String(name))
}

// StrictFrontmatter parses YAML frontmatter strictly; malformed YAML is an error.
func StrictFrontmatter(content string) (*Map, error) {
	if !strings.HasPrefix(content, "---\n") {
		return &Map{}, nil
	}
	end := strings.Index(content[4:], "\n---")
	if end == -1 {
		return nil, Errorf("unterminated frontmatter block")
	}
	data, err := parseYAML(content[4 : 4+end])
	if err != nil {
		return nil, Errorf("malformed YAML frontmatter: %s", strings.TrimPrefix(err.Error(), "yaml: "))
	}
	if data == nil {
		return &Map{}, nil
	}
	m, ok := data.(*Map)
	if !ok {
		return nil, Errorf("frontmatter must be a YAML mapping")
	}
	return m, nil
}

// Frontmatter parses YAML frontmatter leniently, returning the mapping and the body.
func Frontmatter(text string) (*Map, string) {
	if strings.HasPrefix(text, "---\n") {
		if end := strings.Index(text[4:], "\n---"); end != -1 {
			end += 4
			data, err := parseYAML(text[4:end])
			m, ok := data.(*Map)
			if err != nil || !ok {
				m = &Map{}
			}
			return m, text[end+4:]
		}
	}
	return &Map{}, text
}

// Casefold folds case like Python's str.casefold, without normalising.
func Casefold(s string) string { return folder.String(s) }
