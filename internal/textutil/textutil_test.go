package textutil

import (
	"slices"
	"testing"
)

// Expected values come from CPython 3.14.

func TestReprMatchesPython(t *testing.T) {
	for in, want := range map[string]string{
		"it's":          `"it's"`,
		`say "hi"`:      `'say "hi"'`,
		"both ' and \"": `'both \' and "'`,
		"tab\there":     `'tab\there'`,
		"é":             `'é'`,
		"\x7f":          `'\x7f'`,
		" ":             `' '`,
	} {
		if got := Repr(in); got != want {
			t.Errorf("Repr(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestSplitlinesMatchesPython(t *testing.T) {
	got := Splitlines("a\r\nb\rc\x0bd\x1ce f\n")
	if want := []string{"a", "b", "c", "d", "e", "f"}; !slices.Equal(got, want) {
		t.Fatalf("got %q", got)
	}
}

func TestDecodeReplaceUsesMaximalSubparts(t *testing.T) {
	if got := DecodeReplace([]byte("a\xff\xfeb\xe2\x82")); got != "a��b�" {
		t.Fatalf("got %q", got)
	}
	if got := DecodeReplace([]byte("\xed\xa0\x80x")); got != "���x" {
		t.Fatalf("surrogate: got %q", got)
	}
}

func TestDecodeStrictReasons(t *testing.T) {
	for in, want := range map[string]string{
		"ab\xff":    "'utf-8' codec can't decode byte 0xff in position 2: invalid start byte",
		"a\xe2\x82": "'utf-8' codec can't decode byte 0xe2 in position 1: unexpected end of data",
		"a\xe2(b":   "'utf-8' codec can't decode byte 0xe2 in position 1: invalid continuation byte",
	} {
		_, err := DecodeStrict([]byte(in))
		if err == nil || err.Error() != want {
			t.Errorf("%q: got %v, want %s", in, err, want)
		}
	}
}

func TestNumberFormattingMatchesPython(t *testing.T) {
	for f, want := range map[float64]string{30: "30", 0.2: "0.2", 1e-5: "1e-05", 123456789: "1.23457e+08", 1800: "1800"} {
		if got := G6(f); got != want {
			t.Errorf("G6(%v) = %s, want %s", f, got, want)
		}
	}
	for f, want := range map[float64]string{0.1: "0.1", 1e16: "1e+16", 1.5: "1.5", 2: "2.0", 1e-5: "1e-05", 123456789012345678: "1.2345678901234568e+17"} {
		if got := FloatRepr(f); got != want {
			t.Errorf("FloatRepr(%v) = %s, want %s", f, got, want)
		}
	}
}

func TestQuotePathMatchesURLLibQuote(t *testing.T) {
	if got := QuotePath("Notes/Über Sicht (1)+a~b.md"); got != "Notes/%C3%9Cber%20Sicht%20%281%29%2Ba~b.md" {
		t.Fatal(got)
	}
}
