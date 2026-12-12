package vault

import (
	"slices"
	"strings"
	"testing"
)

// Expected values come from PyYAML 6 safe_load and difflib on CPython 3.14.

func TestYAMLResolvesScalarsLikePyYAML(t *testing.T) {
	doc := "a: yes\nb: No\nc: 010\nd: 1_000\ne: 0x1F\nf: 1.5e3\ng: .inf\nh: ~\ni: 2026-01-01\n" +
		"j: 2026-01-01 10:00:00\nk: 0b101\nl: +12\nm: 1:30\nn: '010'\no: [on, off, y, n]\np: 2026-1-1"
	v, err := parseYAML(doc)
	if err != nil {
		t.Fatal(err)
	}
	m := v.(*Map)
	want := map[string]string{
		"a": "True", "b": "False", "c": "8", "d": "1000", "e": "31", "f": "1.5e3", "g": "inf", "h": "None",
		"i": "2026-01-01", "j": "2026-01-01 10:00:00", "k": "5", "l": "12", "m": "90", "n": "010",
		"o": "[True, False, 'y', 'n']", "p": "2026-1-1",
	}
	for k, w := range want {
		got, _ := m.Get(k)
		if Str(got) != w {
			t.Errorf("%s: got %s, want %s", k, Str(got), w)
		}
	}
	if _, isString := mustGet(m, "f").(string); !isString {
		t.Error("1.5e3 must stay a string under YAML 1.1")
	}
	if Truthy(mustGet(m, "h")) || !Truthy(mustGet(m, "a")) || Truthy(mustGet(m, "b")) {
		t.Error("truthiness")
	}
}

func mustGet(m *Map, k string) any { v, _ := m.Get(k); return v }

func TestStrictFrontmatterErrors(t *testing.T) {
	for doc, want := range map[string]string{
		"---\nfoo: [unclosed\n---\n":      "malformed YAML frontmatter",
		"---\n- a\n- b\n---\n":            "frontmatter must be a YAML mapping",
		"---\nfoo: 1\nno end\n":           "unterminated frontmatter block",
		"---\ncreated: 2026-02-30\n---\n": "malformed YAML frontmatter",
	} {
		if _, err := StrictFrontmatter(doc); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want %s", doc, err, want)
		}
	}
}

func TestCloseMatchesMatchesDifflib(t *testing.T) {
	for _, tc := range []struct {
		word   string
		pool   []string
		cutoff float64
		want   []string
	}{
		{"Seeds", []string{"Seed", "Seeding", "Sees", "seeds", "Weed"}, 0.8, []string{"Sees", "Seed", "seeds"}},
		{"deploy-pipeline", []string{"deploy pipeline", "Deploy Pipeline", "deploy_pipelines", "pipeline deploy"}, 0.6,
			[]string{"deploy pipeline", "deploy_pipelines", "Deploy Pipeline"}},
		// Long strings switch on difflib's popular-element heuristic.
		{strings.Repeat("a", 210) + "b", []string{strings.Repeat("a", 209) + "bb", strings.Repeat("a", 211), strings.Repeat("c", 200)}, 0.5,
			[]string{strings.Repeat("a", 209) + "bb", strings.Repeat("a", 211)}},
	} {
		if got := closeMatches(tc.word, tc.pool, 5, tc.cutoff); !slices.Equal(got, tc.want) {
			t.Errorf("%.20s: got %q, want %q", tc.word, got, tc.want)
		}
	}
}

func TestFoldTreatsCaseAndNormalisationAlike(t *testing.T) {
	if Fold("Ärchiv") != Fold("ärchiv") || Fold("Ärchiv") != Fold("Ärchiv") || Fold(".GIT") != Fold(".git") {
		t.Fatal("fold")
	}
}

func TestWikilinksSkipEmbedsAndCode(t *testing.T) {
	text := "See [[A]] and ![[b.png]], `[[C]]`, [[D|alias]] [[E#h]]\n```\n[[F]]\n```\n![[G]][[H]]"
	if got := Outlinks(text); !slices.Equal(got, []string{"A", "D", "E", "H"}) {
		t.Fatalf("outlinks %q", got)
	}
	if got := Embeds(text); !slices.Equal(got, []string{"G", "b.png"}) {
		t.Fatalf("embeds %q", got)
	}
}

func TestYAMLTagsDocumentsAndOverflowLikePyYAML(t *testing.T) {
	for doc, want := range map[string]string{
		"a: !!seq [x]":                    "{'a': ['x']}",
		"a: ! {b: 1}":                     "{'a': {'b': 1}}",
		"a: !<tag:yaml.org,2002:seq> [x]": "{'a': ['x']}",
		"!!map {a: 1}":                    "{'a': 1}",
		"a: 1\n...\n# c\n":                "{'a': 1}",
		"a: 1.0e+999":                     "{'a': inf}",
		"a: -1.0e+999":                    "{'a': -inf}",
		"a: !!float 1e999":                "{'a': inf}",
		"a: 1.0e-999":                     "{'a': 0.0}",
		// PyYAML builds a set and tuples here; their nearest values here.
		"a: !!set {x, y}":     "{'a': {'x': None, 'y': None}}",
		"a: !!omap [{b: 1}]":  "{'a': [['b', 1]]}",
		"a: !!pairs [{b: 1}]": "{'a': [['b', 1]]}",
	} {
		v, err := parseYAML(doc)
		if err != nil || repr(v) != want {
			t.Errorf("%q: got %s, %v; want %s", doc, repr(v), err, want)
		}
	}
	for doc, want := range map[string]string{
		"tags: !foo [a]":       "could not determine a constructor for the tag '!foo'",
		"!foo {a: 1}":          "could not determine a constructor for the tag '!foo'",
		"a: !!python/list [x]": "could not determine a constructor",
		"a: !!str [x]":         "expected a scalar node, but found sequence",
		"a: !!map [x]":         "expected a mapping node, but found sequence",
		"a: !!seq {b: 1}":      "expected a sequence node, but found mapping",
		"a: !!omap [x]":        "expected a single mapping item",
		"a: 1\n...\nb: 2":      "did not find expected <document start>",
		"a: 1\n---\n":          "expected a single document in the stream",
		"a: 1\n--- b\n":        "expected a single document in the stream",
	} {
		if _, err := parseYAML(doc); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want %s", doc, err, want)
		}
	}
	// A note's frontmatter goes through the same parser.
	if _, err := StrictFrontmatter("---\ntags: !foo [a]\n---\nbody\n"); err == nil {
		t.Error("strict frontmatter accepted an unknown tag")
	}
}
