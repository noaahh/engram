package vault

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// These tests bound the work done on hostile note text. Each input is cheap
// to send (a few hundred bytes, or 128 KB against a 512 KB note cap) and used
// to cost seconds to minutes; each now has to finish well under a second
// (it takes under 100 ms), allowing for the race detector's slowdown.

const workLimit = time.Second * raceSlowdown

func within(t *testing.T, what string, f func()) {
	t.Helper()
	start := time.Now()
	f()
	took := time.Since(start)
	t.Logf("%s: %v", what, took)
	if took > workLimit {
		t.Errorf("%s took %v, want under %v", what, took, workLimit)
	}
}

// aliasBomb nests levels of ten aliases each over a ten-item list, so it
// expands to 10^(levels+1) values in under 500 bytes.
func aliasBomb(levels int) string {
	var b strings.Builder
	b.WriteString("a: &a [x,x,x,x,x,x,x,x,x,x]\n")
	prev := "a"
	for i := range levels {
		name := fmt.Sprintf("l%d", i)
		fmt.Fprintf(&b, "%s: &%s [%s]\n", name, name, strings.TrimSuffix(strings.Repeat("*"+prev+",", 10), ","))
		prev = name
	}
	b.WriteString("categories: [x]\n")
	return b.String()
}

func TestAliasExpansionIsBounded(t *testing.T) {
	doc := "---\n" + aliasBomb(8) + "---\nbody [[link]]\n"
	if len(doc) > 500 {
		t.Fatalf("bomb is %d bytes", len(doc))
	}
	within(t, "strict parse of an alias bomb", func() {
		if _, err := StrictFrontmatter(doc); err == nil || !strings.Contains(err.Error(), "aliases expand to too many values") {
			t.Errorf("strict: got %v", err)
		}
	})
	within(t, "lenient parse of an alias bomb", func() {
		if m, _ := Frontmatter(doc); len(m.Keys) != 0 {
			t.Errorf("lenient: got %d keys, want none", len(m.Keys))
		}
	})
	// Ordinary alias use still works, merge keys included.
	m, err := StrictFrontmatter("---\nbase: &b {status: draft, tags: [a, b]}\nnote:\n  <<: *b\n  status: done\nagain: *b\n---\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := repr(m); got != "{'base': {'status': 'draft', 'tags': ['a', 'b']}, 'note': {'status': 'done', 'tags': ['a', 'b']}, "+
		"'again': {'status': 'draft', 'tags': ['a', 'b']}}" {
		t.Errorf("aliases: %s", got)
	}
}

func TestLinkExtractionIsLinear(t *testing.T) {
	const size = 128 * 1024
	for _, unit := range []string{"![[x", "![[", "[[x![[", "[[", "![[]", "[[x|", "`[[x", "```\n[[x\n", "![[x]]"} {
		text := strings.Repeat(unit, size/len(unit))
		within(t, fmt.Sprintf("links in %q x %d", unit, size/len(unit)), func() {
			Outlinks(text)
			Embeds(text)
		})
	}
	// Each rejected "![[" is skipped, and a target is still found after it.
	if got := Outlinks(strings.Repeat("![[x", 1000) + " [[Real]]"); len(got) != 1 || got[0] != "Real" {
		t.Errorf("got %q", got)
	}
	if got := Outlinks("[[[a]] ![[[b]] [[]] [[c|d]] [[e#f]] x[[g"); strings.Join(got, ",") != "[a,b,c,e,g" {
		t.Errorf("got %q", got)
	}
}

func TestSecretScanIsLinear(t *testing.T) {
	const size = 128 * 1024
	units := []string{
		"xtoken=1", "token=", "token='", "token= ", "token=a", "token='a", "api_key-", "secret_x:", "password\t=\t",
		"ſtoken=", "-----BEGIN ", "AKIA", "ghp_", "github_pat_", "xoxb-", "eyJ", "eyJaaaaaaaaaaaaaaaaaaaaa.", "sk-", "sk_live_", "AIza",
	}
	for _, unit := range units {
		text := strings.Repeat(unit, size/len(unit))
		within(t, fmt.Sprintf("secrets in %q x %d", unit, size/len(unit)), func() {
			if err := CheckSecrets(text, &text); err != nil {
				t.Errorf("%q: a baseline holding the same text must pass: %v", unit, err)
			}
		})
	}
	// One long value with no digit, then a real assignment after it.
	text := "token=" + strings.Repeat("a", size) + " api_key=" + "abcdef0123456789"
	within(t, "a long value without a digit", func() {
		if err := CheckSecrets(text, nil); err == nil || !strings.Contains(err.Error(), "credential assignment") {
			t.Errorf("got %v", err)
		}
	})
}

func TestCredentialAssignmentsMatchPython(t *testing.T) {
	// Match sets from Python's re.finditer over the original patterns.
	for _, tc := range []struct {
		text          string
		quoted, plain []string
	}{
		{"api_key = 'abcdef123456'", []string{"api_key = 'abcdef123456'"}, nil},
		{`"client_secret": "abcdefghijklmn"`, []string{`secret": "abcdefghijklmn"`}, nil},
		{"DB_PASSWORD=hunter2hunter2hunter2", nil, []string{"PASSWORD=hunter2hunter2hunter2"}},
		{"token=abcdefghijklmnopqrstuvwxyz", nil, nil},
		{"xtoken=abcdefghijklmnop1", nil, nil},
		{"\u017ftoken=abcdefghijklmnop1 token=token=abc0123456789xyz", nil, []string{"token=token=abc0123456789xyz"}},
		{"api-key-id\u3000:\u00a0\u212aabcdefghijklmn5", nil, []string{"api-key-id\u3000:\u00a0\u212aabcdefghijklmn5"}},
		{"token=xtoken=1api_keyxtoken=1", nil, []string{"token=xtoken=1api_keyxtoken=1"}},
		{"secret:'ééééééééééééé'", []string{"secret:'ééééééééééééé'"}, nil},
	} {
		for i, want := range [][]string{tc.quoted, tc.plain} {
			got := secretPatterns[len(secretPatterns)-2+i].matches(tc.text, new(*charIndex))
			if len(got) != len(want) {
				t.Errorf("%q pattern %d: got %v, want %q", tc.text, i, got, want)
				continue
			}
			for _, w := range want {
				if !got[w] {
					t.Errorf("%q pattern %d: got %v, want %q", tc.text, i, got, want)
				}
			}
		}
	}
}
