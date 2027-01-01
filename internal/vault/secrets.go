package vault

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/noaahh/engram/internal/textutil"
)

type secretPattern struct {
	label string
	// literal is in every match of re. Looking for it first is far cheaper
	// than running re, which begins with \b and so has no prefix to seek.
	literal string
	// re finds the pattern; nil for the credential assignments, which
	// credentialMatches scans for.
	re *regexp.Regexp
	// quoted selects which credential assignment: a quoted value or a bare one.
	quoted bool
}

// Go's \b is ASCII-only where Python's is Unicode-aware, so next to a
// non-ASCII letter these patterns match where the old ones did not. That only
// ever rejects more.
var secretPatterns = []secretPattern{
	{label: "private key", literal: "PRIVATE KEY-----", re: regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)},
	{label: "AWS access key", literal: "AKIA", re: regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{label: "GitHub token", literal: "gh", re: regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,}\b`)},
	{label: "GitHub fine-grained token", literal: "github_pat_", re: regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{22,}`)},
	{label: "Slack token", literal: "xox", re: regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)},
	{label: "JWT", literal: "eyJ", re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{20,}\.eyJ[A-Za-z0-9_-]{20,}\b`)},
	{label: "sk- API key", literal: "sk-", re: regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{20,}`)},
	{label: "Stripe key", literal: "k_live_", re: regexp.MustCompile(`\b[rs]k_live_[A-Za-z0-9]{16,}`)},
	{label: "Google API key", literal: "AIza", re: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}`)},
	{label: "quoted credential assignment", quoted: true},
	{label: "credential assignment"},
}

func (p secretPattern) matches(text string, idx **charIndex) map[string]bool {
	if p.re == nil {
		return credentialMatches(text, p.quoted, idx)
	}
	found := map[string]bool{}
	if !strings.Contains(text, p.literal) {
		return found
	}
	for _, m := range p.re.FindAllString(text, -1) {
		found[m] = true
	}
	return found
}

// The credential assignments are, in Python's syntax, with re.IGNORECASE:
//
//	(?<![A-Za-z0-9])KEY(?:[_-][A-Za-z0-9_-]*)?['"]?\s*[:=]\s*['"][^'"\s]{12,}['"]
//	(?<![A-Za-z0-9])KEY(?:[_-][A-Za-z0-9_-]*)?['"]?\s*[:=]\s*(?=[A-Za-z0-9_+/=.-]*[0-9])[A-Za-z0-9_+/=.-]{16,}
//
// where KEY is api[_-]?key|apikey|secret|token|passwd|password|access[_-]?key.
// RE2 has neither the lookbehind nor the lookahead, and emulating them by
// running the pattern again one character after each rejected candidate
// rescans the rest of a long value every time, which is quadratic. Every part
// after KEY is deterministic (no shorter choice of a greedy run can lead to a
// match, because the next part never starts with a character of that run),
// so the scan below takes each run in one step from precomputed run ends.
var secretKeyRE = regexp.MustCompile(`(?i)api[_-]?key|apikey|secret|token|passwd|password|access[_-]?key`)

// charIndex holds, for every rune boundary of a text, where the run of each
// character class starting there ends, where the next digit is, and how many
// runes come before it. Offsets are bytes. A text without keys has only them.
type charIndex struct {
	keys      [][2]int // start and end of every KEY not preceded by [A-Za-z0-9]
	suffixEnd []int32  // [A-Za-z0-9_-], case-insensitively
	valueEnd  []int32  // [A-Za-z0-9_+/=.-], case-insensitively
	quotedEnd []int32  // [^'"\s]
	spaceEnd  []int32  // \s
	nextDigit []int32
	runes     []int32
}

// foldsToASCIILetter covers the two non-ASCII runes a case-insensitive
// [A-Za-z] also matches: U+017F (long s) and U+212A (Kelvin sign).
func foldsToASCIILetter(r rune) bool { return r == 0x17f || r == 0x212a }

func isASCIILetterOrDigit(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
}

func newCharIndex(text string) *charIndex {
	n := len(text)
	keys := credentialKeys(text)
	if len(keys) == 0 {
		return &charIndex{}
	}
	ix := &charIndex{
		keys:      keys,
		suffixEnd: make([]int32, n+1), valueEnd: make([]int32, n+1), quotedEnd: make([]int32, n+1),
		spaceEnd: make([]int32, n+1), nextDigit: make([]int32, n+1), runes: make([]int32, n+1),
	}
	type span struct {
		at, size int
		r        rune
	}
	spans := make([]span, 0, n)
	count := int32(0)
	for i := 0; i < n; {
		r, size := utf8.DecodeRuneInString(text[i:])
		spans = append(spans, span{i, size, r})
		ix.runes[i] = count
		count++
		i += size
	}
	ix.runes[n] = count
	for _, a := range []*[]int32{&ix.suffixEnd, &ix.valueEnd, &ix.quotedEnd, &ix.spaceEnd, &ix.nextDigit} {
		(*a)[n] = int32(n)
	}
	for k := len(spans) - 1; k >= 0; k-- {
		at, next, r := spans[k].at, spans[k].at+spans[k].size, spans[k].r
		letter := isASCIILetterOrDigit(r) || foldsToASCIILetter(r)
		ix.suffixEnd[at] = pick(letter || r == '_' || r == '-', ix.suffixEnd[next], at)
		ix.valueEnd[at] = pick(letter || strings.ContainsRune("_+/=.-", r), ix.valueEnd[next], at)
		ix.quotedEnd[at] = pick(r != '\'' && r != '"' && !textutil.IsSpace(r), ix.quotedEnd[next], at)
		ix.spaceEnd[at] = pick(textutil.IsSpace(r), ix.spaceEnd[next], at)
		ix.nextDigit[at] = pick(r < '0' || r > '9', ix.nextDigit[next], at)
	}
	return ix
}

func pick(inRun bool, runEnd int32, at int) int32 {
	if inRun {
		return runEnd
	}
	return int32(at)
}

func isQuote(b byte) bool { return b == '\'' || b == '"' }

// credentialAt matches what follows KEY when KEY ends at p, returning the end
// of the match.
func (ix *charIndex) credentialAt(text string, p int, quoted bool) (int, bool) {
	n := len(text)
	if p < n && (text[p] == '_' || text[p] == '-') {
		p = int(ix.suffixEnd[p+1])
	}
	if p < n && isQuote(text[p]) {
		p++
	}
	p = int(ix.spaceEnd[p])
	if p >= n || text[p] != ':' && text[p] != '=' {
		return 0, false
	}
	p = int(ix.spaceEnd[p+1])
	if quoted {
		if p >= n || !isQuote(text[p]) {
			return 0, false
		}
		q := int(ix.quotedEnd[p+1])
		if ix.runes[q]-ix.runes[p+1] < 12 || q >= n || !isQuote(text[q]) {
			return 0, false
		}
		return q + 1, true
	}
	e := int(ix.valueEnd[p])
	if ix.runes[e]-ix.runes[p] < 16 || int(ix.nextDigit[p]) >= e {
		return 0, false
	}
	return e, true
}

// credentialKeys finds every place KEY matches, overlapping ones included.
func credentialKeys(text string) [][2]int {
	var keys [][2]int
	for pos := 0; pos < len(text); {
		loc := secretKeyRE.FindStringIndex(text[pos:])
		if loc == nil {
			break
		}
		start, end := pos+loc[0], pos+loc[1]
		_, size := utf8.DecodeRuneInString(text[start:])
		pos = start + size
		if before, _ := utf8.DecodeLastRuneInString(text[:start]); start > 0 && (isASCIILetterOrDigit(before) || foldsToASCIILetter(before)) {
			continue
		}
		keys = append(keys, [2]int{start, end})
	}
	return keys
}

// credentialMatches returns every distinct credential assignment in text,
// scanning like a backtracking engine: a candidate that fails is retried at
// the next key, and a match resumes the scan at its end. idx caches the keys
// and the character index between the two assignment patterns.
func credentialMatches(text string, quoted bool, idx **charIndex) map[string]bool {
	if *idx == nil {
		*idx = newCharIndex(text)
	}
	found := map[string]bool{}
	pos := 0
	for _, key := range (*idx).keys {
		if key[0] < pos {
			continue
		}
		if end, ok := (*idx).credentialAt(text, key[1], quoted); ok {
			found[text[key[0]:end]] = true
			pos = end
		}
	}
	return found
}

// CheckSecrets rejects text matching known secret patterns.
//
// With a baseline, only matches the baseline does not already contain count,
// so an edit is judged on what it adds to a note, including a secret it
// assembles from text that was already there.
func CheckSecrets(text string, baseline *string) error {
	var hits []string
	var textIdx, baseIdx *charIndex
	for _, p := range secretPatterns {
		found := p.matches(text, &textIdx)
		if len(found) == 0 {
			continue
		}
		var before map[string]bool
		if baseline != nil {
			before = p.matches(*baseline, &baseIdx)
		}
		for m := range found {
			if !before[m] {
				hits = append(hits, p.label)
				break
			}
		}
	}
	if len(hits) > 0 {
		if len(hits) > 3 {
			hits = hits[:3]
		}
		return Errorf("content matches secret patterns (%s); secrets never go into the vault, redact or reword",
			strings.Join(hits, "; "))
	}
	return nil
}
