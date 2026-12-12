// Package textutil holds the small string routines whose exact behaviour the
// tool output depends on: Unicode whitespace as Python defines it, line
// splitting, quoting of values in messages, and number formatting.
package textutil

import (
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

// IsSpace reports whether r is whitespace in the sense of Python's
// str.isspace, which is also what Python's \s, str.split() and str.strip()
// use. It differs from unicode.IsSpace in counting U+001C to U+001F.
func IsSpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', 0x1c, 0x1d, 0x1e, 0x1f, ' ', 0x85, 0xa0,
		0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000:
		return true
	}
	return r >= 0x2000 && r <= 0x200a
}

// SpaceClass is IsSpace written as a regular expression character class body.
const SpaceClass = `\t\n\x0b\x0c\r\x1c-\x1f \x{85}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}`

// Strip trims whitespace from both ends.
func Strip(s string) string { return strings.TrimFunc(s, IsSpace) }

// RStrip trims whitespace from the end.
func RStrip(s string) string { return strings.TrimRightFunc(s, IsSpace) }

// Fields splits on runs of whitespace.
func Fields(s string) []string { return strings.FieldsFunc(s, IsSpace) }

// isLineBreak reports the line boundaries of Python's str.splitlines.
func isLineBreak(r rune) bool {
	switch r {
	case '\n', '\r', '\v', '\f', 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029:
		return true
	}
	return false
}

// Splitlines splits like Python's str.splitlines(): on every line boundary
// Python recognises, with \r\n counted once and no trailing empty line.
func Splitlines(s string) []string {
	var lines []string
	start := 0
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if !isLineBreak(r) {
			i += size
			continue
		}
		lines = append(lines, s[start:i])
		i += size
		if r == '\r' && i < len(s) && s[i] == '\n' {
			i++
		}
		start = i
	}
	if start < len(s) {
		lines = append(lines, s[start:])
	}
	return lines
}

// DecodeReplace turns bytes into a string the way bytes.decode("utf-8",
// errors="replace") does: each maximal invalid subsequence (a truncated
// multi-byte sequence counts once) becomes one replacement character.
func DecodeReplace(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	var sb strings.Builder
	sb.Grow(len(b))
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		if r == utf8.RuneError && size == 1 {
			sb.WriteRune(utf8.RuneError)
			b = b[invalidPrefix(b):]
			continue
		}
		sb.Write(b[:size])
		b = b[size:]
	}
	return sb.String()
}

// invalidPrefix is the length of the maximal subpart of an ill-formed
// sequence at the start of b: the lead byte plus the continuation bytes that
// could still have completed it.
func invalidPrefix(b []byte) int {
	c := b[0]
	var need int
	lo, hi := byte(0x80), byte(0xbf)
	switch {
	case c >= 0xc2 && c <= 0xdf:
		need = 1
	case c == 0xe0:
		need, lo = 2, 0xa0
	case c >= 0xe1 && c <= 0xec, c == 0xee, c == 0xef:
		need = 2
	case c == 0xed:
		need, hi = 2, 0x9f
	case c == 0xf0:
		need, lo = 3, 0x90
	case c >= 0xf1 && c <= 0xf3:
		need = 3
	case c == 0xf4:
		need, hi = 3, 0x8f
	default:
		return 1
	}
	n := 1
	for i := 1; i <= need && i < len(b); i++ {
		if b[i] < lo || b[i] > hi {
			break
		}
		lo, hi = 0x80, 0xbf
		n++
	}
	return n
}

// DecodeError describes bytes that are not valid UTF-8, worded like Python's
// UnicodeDecodeError.
type DecodeError struct {
	Byte     byte
	Position int
	Reason   string
}

func (e *DecodeError) Error() string {
	return "'utf-8' codec can't decode byte 0x" + hex2(e.Byte) +
		" in position " + strconv.Itoa(e.Position) + ": " + e.Reason
}

// DecodeStrict returns b as a string, or an error when it is not valid UTF-8.
func DecodeStrict(b []byte) (string, error) {
	if utf8.Valid(b) {
		return string(b), nil
	}
	for i := 0; i < len(b); {
		r, size := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && size == 1 {
			reason := "invalid start byte"
			if c := b[i]; c >= 0xc2 && c <= 0xf4 {
				reason = "invalid continuation byte"
				need := 2
				if c >= 0xe0 {
					need = 3
				}
				if c >= 0xf0 {
					need = 4
				}
				if len(b)-i < need && !utf8.RuneStart(b[len(b)-1]) || len(b)-i == 1 {
					reason = "unexpected end of data"
				}
			}
			return "", &DecodeError{Byte: b[i], Position: i, Reason: reason}
		}
		i += size
	}
	return string(b), nil
}

// Repr quotes a string the way Python's repr() does, so messages read the
// same as before: single quotes unless the text holds a single quote and no
// double quote.
func Repr(s string) string {
	quote := byte('\'')
	if strings.ContainsRune(s, '\'') && !strings.ContainsRune(s, '"') {
		quote = '"'
	}
	var sb strings.Builder
	sb.WriteByte(quote)
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			sb.WriteString(`\x` + hex2(s[i]))
		case r == '\\':
			sb.WriteString(`\\`)
		case r == rune(quote):
			sb.WriteByte('\\')
			sb.WriteByte(quote)
		case r == '\n':
			sb.WriteString(`\n`)
		case r == '\r':
			sb.WriteString(`\r`)
		case r == '\t':
			sb.WriteString(`\t`)
		case r < 0x20 || r == 0x7f:
			sb.WriteString(`\x` + hex2(byte(r)))
		case r >= 0x80 && r < 0xa0:
			sb.WriteString(`\x` + hex2(byte(r)))
		default:
			sb.WriteString(s[i : i+size])
		}
		i += size
	}
	sb.WriteByte(quote)
	return sb.String()
}

func hex2(b byte) string {
	const digits = "0123456789abcdef"
	return string([]byte{digits[b>>4], digits[b&0xf]})
}

// FloatRepr formats a float like Python's repr(): the shortest round-trip
// digits, at least one decimal place, scientific notation outside 1e-4..1e16.
func FloatRepr(f float64) string {
	switch {
	case math.IsInf(f, 1):
		return "inf"
	case math.IsInf(f, -1):
		return "-inf"
	case math.IsNaN(f):
		return "nan"
	}
	e := strconv.FormatFloat(f, 'e', -1, 64)
	mant, expStr, _ := strings.Cut(e, "e")
	exp, _ := strconv.Atoi(expStr)
	if exp < -4 || exp >= 16 {
		sign := "+"
		if exp < 0 {
			sign = "-"
			exp = -exp
		}
		es := strconv.Itoa(exp)
		if len(es) < 2 {
			es = "0" + es
		}
		return mant + "e" + sign + es
	}
	s := strconv.FormatFloat(f, 'f', -1, 64)
	if !strings.ContainsAny(s, ".") {
		s += ".0"
	}
	return s
}

// G6 formats like Python's "{:g}": six significant digits, trailing zeros
// dropped.
func G6(f float64) string {
	return strconvG6(f)
}

func strconvG6(f float64) string {
	s := strconv.FormatFloat(f, 'g', 6, 64)
	// strconv keeps trailing zeros only with '#'; it already matches %g except
	// for the exponent, which Python writes with at least two digits.
	if i := strings.IndexByte(s, 'e'); i >= 0 {
		mant, exp := s[:i], s[i+1:]
		sign := exp[:1]
		digits := exp[1:]
		if len(digits) < 2 {
			digits = "0" + digits
		}
		return mant + "e" + sign + digits
	}
	return s
}

// QuotePath percent-encodes a path like Python's urllib.parse.quote with its
// default safe characters ("/" plus letters, digits and "_.-~").
func QuotePath(s string) string {
	const hexDigits = "0123456789ABCDEF"
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '_' || c == '.' || c == '-' || c == '~' || c == '/' {
			sb.WriteByte(c)
			continue
		}
		sb.WriteByte('%')
		sb.WriteByte(hexDigits[c>>4])
		sb.WriteByte(hexDigits[c&0xf])
	}
	return sb.String()
}

// LastLine returns the last line of the first non-empty text, or fallback.
// It mirrors how the Python version picked an error line from a process.
func LastLine(fallback string, texts ...string) string {
	for _, t := range texts {
		if s := Strip(t); s != "" {
			lines := Splitlines(s)
			return lines[len(lines)-1]
		}
	}
	return fallback
}

// CapitalizeFirst upper-cases the first letter, used to turn Go's errno
// strings into the C strerror wording ("No such file or directory").
func CapitalizeFirst(s string) string {
	if s == "" {
		return s
	}
	r, size := utf8.DecodeRuneInString(s)
	if r >= 'a' && r <= 'z' {
		return string(r-'a'+'A') + s[size:]
	}
	return s
}
