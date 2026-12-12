package vault

import (
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/noaahh/engram/internal/textutil"
)

// The frontmatter is read into plain Go values typed the way PyYAML's
// safe_load types them (YAML 1.1 rules: yes/no/on/off are booleans, dates
// are dates, duplicate keys keep the last value), so a note is judged the
// same as before. The YAML library parses the syntax; the typing is done here
// from its node tree.

// Map is a YAML mapping that keeps key order. Keys are usually strings.
type Map struct {
	Keys   []any
	Values []any
}

// Get returns the value for a string key.
func (m *Map) Get(key string) (any, bool) {
	if m == nil {
		return nil, false
	}
	for i := len(m.Keys) - 1; i >= 0; i-- {
		if k, ok := m.Keys[i].(string); ok && k == key {
			return m.Values[i], true
		}
	}
	return nil, false
}

func (m *Map) set(key, value any) {
	for i, k := range m.Keys {
		if keyEqual(k, key) {
			m.Values[i] = value
			return
		}
	}
	m.Keys = append(m.Keys, key)
	m.Values = append(m.Values, value)
}

func keyEqual(a, b any) bool {
	switch av := a.(type) {
	case string, bool, int64, float64, nil:
		return a == b
	case Date:
		bv, ok := b.(Date)
		return ok && av == bv
	}
	return false
}

// Date is a YAML date without a time.
type Date struct{ Y, M, D int }

func (d Date) String() string { return fmt.Sprintf("%04d-%02d-%02d", d.Y, d.M, d.D) }

// DateTime is a YAML timestamp with a time, rendered like Python's str(datetime).
type DateTime struct{ Text string }

func (d DateTime) String() string { return d.Text }

var (
	reBool  = regexp.MustCompile(`^(?:yes|Yes|YES|no|No|NO|true|True|TRUE|false|False|FALSE|on|On|ON|off|Off|OFF)$`)
	reFloat = regexp.MustCompile(`^(?:[-+]?(?:[0-9][0-9_]*)\.[0-9_]*(?:[eE][-+][0-9]+)?|\.[0-9][0-9_]*(?:[eE][-+][0-9]+)?|[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+\.[0-9_]*|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))$`)
	reInt   = regexp.MustCompile(`^(?:[-+]?0b[0-1_]+|[-+]?0[0-7_]+|[-+]?(?:0|[1-9][0-9_]*)|[-+]?0x[0-9a-fA-F_]+|[-+]?[1-9][0-9_]*(?::[0-5]?[0-9])+)$`)
	reNull  = regexp.MustCompile(`^(?:~|null|Null|NULL|)$`)
	reDate  = regexp.MustCompile(`^([0-9]{4})-([0-9]{2})-([0-9]{2})$`)
	reTime  = regexp.MustCompile(`^([0-9]{4})-([0-9]{1,2})-([0-9]{1,2})(?:[Tt]|[ \t]+)([0-9]{1,2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]*))?(?:[ \t]*(Z|[-+][0-9]{1,2}(?::[0-9]{2})?))?$`)
)

// maxAliasValues bounds the values built through aliases. Every use of an
// alias builds its own copy of the anchored value, so without a bound a few
// hundred bytes of nested aliases ("billion laughs") would expand into
// billions of values.
const maxAliasValues = 10000

var errAliasExpansion = errors.New("YAML aliases expand to too many values")

// parseYAML parses one YAML document into typed values. An empty document is
// nil. A second document in the source is an error, as with PyYAML's
// safe_load.
func parseYAML(src string) (any, error) {
	dec := yaml.NewDecoder(strings.NewReader(src))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		return nil, err
	}
	var next yaml.Node
	if err := dec.Decode(&next); !errors.Is(err, io.EOF) {
		line := next.Line
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("expected a single document in the stream, but found another document (line %d)", line)
	}
	if doc.Kind == 0 || len(doc.Content) == 0 {
		return nil, nil
	}
	var c constructor
	return c.construct(doc.Content[0], 0, false)
}

// constructor builds typed values from a node tree and counts the values it
// builds on behalf of aliases.
type constructor struct{ aliasValues int }

func (c *constructor) construct(n *yaml.Node, depth int, viaAlias bool) (any, error) {
	if depth > 200 {
		return nil, errors.New("YAML nesting is too deep")
	}
	if viaAlias {
		c.aliasValues++
		if c.aliasValues > maxAliasValues {
			return nil, errAliasExpansion
		}
	}
	switch n.Kind {
	case yaml.AliasNode:
		return c.construct(n.Alias, depth+1, true)
	case yaml.DocumentNode:
		if len(n.Content) == 0 {
			return nil, nil
		}
		return c.construct(n.Content[0], depth+1, viaAlias)
	case yaml.SequenceNode:
		tag, err := collectionTag(n, "!!seq", "!!omap", "!!pairs")
		if err != nil {
			return nil, err
		}
		out := make([]any, 0, len(n.Content))
		for _, item := range n.Content {
			v, err := c.construct(item, depth+1, viaAlias)
			if err != nil {
				return nil, err
			}
			if tag != "!!seq" {
				// An ordered map or pairs: [{k: v}, ...] becomes [[k, v], ...].
				m, ok := v.(*Map)
				if !ok || len(m.Keys) != 1 {
					return nil, fmt.Errorf("while constructing an ordered map, expected a single mapping item (line %d)", item.Line)
				}
				v = []any{m.Keys[0], m.Values[0]}
			}
			out = append(out, v)
		}
		return out, nil
	case yaml.MappingNode:
		// A !!set is a mapping whose values are all null, and stays one.
		if _, err := collectionTag(n, "!!map", "!!set"); err != nil {
			return nil, err
		}
		m := &Map{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			kn, vn := n.Content[i], n.Content[i+1]
			if kn.Kind == yaml.ScalarNode && kn.Style&(yaml.TaggedStyle|yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle) == 0 && kn.Value == "<<" {
				if err := c.merge(m, vn, depth, viaAlias); err != nil {
					return nil, err
				}
				continue
			}
			k, err := c.construct(kn, depth+1, viaAlias)
			if err != nil {
				return nil, err
			}
			switch k.(type) {
			case []any, *Map:
				return nil, fmt.Errorf("while constructing a mapping, found unhashable key (line %d)", kn.Line)
			}
			v, err := c.construct(vn, depth+1, viaAlias)
			if err != nil {
				return nil, err
			}
			m.set(k, v)
		}
		return m, nil
	case yaml.ScalarNode:
		return scalar(n)
	}
	return nil, fmt.Errorf("unsupported YAML node (line %d)", n.Line)
}

// collectionTag returns the tag of a sequence or mapping node, which must be
// one of allowed (the first is the plain one). PyYAML's safe_load refuses
// any other tag on a collection.
func collectionTag(n *yaml.Node, allowed ...string) (string, error) {
	if n.Style&yaml.TaggedStyle == 0 || n.Tag == "!" {
		return allowed[0], nil
	}
	for _, tag := range allowed {
		if n.Tag == tag {
			return tag, nil
		}
	}
	found := "sequence"
	if n.Kind == yaml.MappingNode {
		found = "mapping"
	}
	switch n.Tag {
	case "!!str", "!!int", "!!float", "!!bool", "!!null", "!!timestamp", "!!binary":
		return "", fmt.Errorf("expected a scalar node, but found %s (line %d)", found, n.Line)
	case "!!seq", "!!omap", "!!pairs":
		return "", fmt.Errorf("expected a sequence node, but found %s (line %d)", found, n.Line)
	case "!!map", "!!set":
		return "", fmt.Errorf("expected a mapping node, but found %s (line %d)", found, n.Line)
	}
	return "", fmt.Errorf("could not determine a constructor for the tag %s (line %d)", textutil.Repr(n.Tag), n.Line)
}

func (c *constructor) merge(m *Map, vn *yaml.Node, depth int, viaAlias bool) error {
	v, err := c.construct(vn, depth+1, viaAlias)
	if err != nil {
		return err
	}
	var sources []*Map
	switch t := v.(type) {
	case *Map:
		sources = []*Map{t}
	case []any:
		for _, item := range t {
			mm, ok := item.(*Map)
			if !ok {
				return errors.New("while constructing a mapping, expected a mapping for merging")
			}
			sources = append(sources, mm)
		}
	default:
		return errors.New("while constructing a mapping, expected a mapping or list of mappings for merging")
	}
	for _, src := range sources {
		for i, k := range src.Keys {
			if _, exists := lookup(m, k); !exists {
				m.set(k, src.Values[i])
			}
		}
	}
	return nil
}

func lookup(m *Map, key any) (any, bool) {
	for i, k := range m.Keys {
		if keyEqual(k, key) {
			return m.Values[i], true
		}
	}
	return nil, false
}

func scalar(n *yaml.Node) (any, error) {
	tag := ""
	switch {
	case n.Style&yaml.TaggedStyle != 0:
		tag = n.Tag
	case n.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle) != 0:
		tag = "!!str"
	default:
		tag = implicitTag(n.Value)
	}
	switch tag {
	case "!", "!!str", "tag:yaml.org,2002:str":
		return n.Value, nil
	case "!!null":
		return nil, nil
	case "!!bool":
		switch strings.ToLower(n.Value) {
		case "yes", "true", "on":
			return true, nil
		case "no", "false", "off":
			return false, nil
		}
		return nil, fmt.Errorf("invalid boolean %q (line %d)", n.Value, n.Line)
	case "!!int":
		return constructInt(n.Value, n.Line)
	case "!!float":
		return constructFloat(n.Value, n.Line)
	case "!!timestamp":
		return constructTimestamp(n.Value, n.Line)
	case "!!value":
		return nil, fmt.Errorf("could not determine a constructor for the tag 'tag:yaml.org,2002:value' (line %d)", n.Line)
	case "!!binary":
		return n.Value, nil
	}
	return nil, fmt.Errorf("could not determine a constructor for the tag %s (line %d)", textutil.Repr(n.Tag), n.Line)
}

func implicitTag(v string) string {
	switch {
	case reBool.MatchString(v):
		return "!!bool"
	case reInt.MatchString(v):
		return "!!int"
	case reFloat.MatchString(v):
		return "!!float"
	case reNull.MatchString(v):
		return "!!null"
	case reDate.MatchString(v) || reTime.MatchString(v):
		return "!!timestamp"
	case v == "=":
		return "!!value"
	}
	return "!!str"
}

func constructInt(raw string, line int) (any, error) {
	v := strings.ReplaceAll(raw, "_", "")
	sign := int64(1)
	if strings.HasPrefix(v, "-") {
		sign = -1
		v = v[1:]
	} else if strings.HasPrefix(v, "+") {
		v = v[1:]
	}
	var (
		n   int64
		err error
	)
	switch {
	case v == "0":
		return int64(0), nil
	case strings.HasPrefix(v, "0b"):
		n, err = strconv.ParseInt(v[2:], 2, 64)
	case strings.HasPrefix(v, "0x"):
		n, err = strconv.ParseInt(v[2:], 16, 64)
	case strings.HasPrefix(v, "0"):
		n, err = strconv.ParseInt(v[1:], 8, 64)
	case strings.Contains(v, ":"):
		base := int64(1)
		for _, d := range reverse(strings.Split(v, ":")) {
			x, perr := strconv.ParseInt(d, 10, 64)
			if perr != nil {
				err = perr
				break
			}
			n += x * base
			base *= 60
		}
	default:
		n, err = strconv.ParseInt(v, 10, 64)
	}
	if err != nil {
		// Out of int64 range: PyYAML would keep a big integer; a float keeps
		// truthiness and display close enough for frontmatter.
		f, ferr := parseFloat(v)
		if ferr != nil {
			return nil, fmt.Errorf("invalid integer %q (line %d)", raw, line)
		}
		return float64(sign) * f, nil
	}
	return sign * n, nil
}

func reverse(s []string) []string {
	out := make([]string, len(s))
	for i, v := range s {
		out[len(s)-1-i] = v
	}
	return out
}

func constructFloat(raw string, line int) (any, error) {
	v := strings.ToLower(strings.ReplaceAll(raw, "_", ""))
	sign := 1.0
	if strings.HasPrefix(v, "-") {
		sign = -1
		v = v[1:]
	} else if strings.HasPrefix(v, "+") {
		v = v[1:]
	}
	switch {
	case v == ".inf":
		return sign * math.Inf(1), nil
	case v == ".nan":
		return math.NaN(), nil
	case strings.Contains(v, ":"):
		base := 1.0
		total := 0.0
		for _, d := range reverse(strings.Split(v, ":")) {
			x, err := parseFloat(d)
			if err != nil {
				return nil, fmt.Errorf("invalid float %q (line %d)", raw, line)
			}
			total += x * base
			base *= 60
		}
		return sign * total, nil
	}
	f, err := parseFloat(v)
	if err != nil {
		return nil, fmt.Errorf("invalid float %q (line %d)", raw, line)
	}
	return sign * f, nil
}

// parseFloat reads a float the way Python's float() does: a value too large
// for a float64 is infinity rather than an error.
func parseFloat(s string) (float64, error) {
	f, err := strconv.ParseFloat(s, 64)
	if errors.Is(err, strconv.ErrRange) {
		return f, nil
	}
	return f, err
}

func constructTimestamp(raw string, line int) (any, error) {
	if m := reDate.FindStringSubmatch(raw); m != nil {
		y, _ := strconv.Atoi(m[1])
		mo, _ := strconv.Atoi(m[2])
		d, _ := strconv.Atoi(m[3])
		if !validDate(y, mo, d) {
			return nil, fmt.Errorf("invalid date %q (line %d)", raw, line)
		}
		return Date{y, mo, d}, nil
	}
	m := reTime.FindStringSubmatch(raw)
	if m == nil {
		return nil, fmt.Errorf("invalid timestamp %q (line %d)", raw, line)
	}
	num := func(s string) int { x, _ := strconv.Atoi(s); return x }
	y, mo, d, h, mi, s := num(m[1]), num(m[2]), num(m[3]), num(m[4]), num(m[5]), num(m[6])
	if !validDate(y, mo, d) || h > 23 || mi > 59 || s > 59 {
		return nil, fmt.Errorf("invalid timestamp %q (line %d)", raw, line)
	}
	text := fmt.Sprintf("%04d-%02d-%02d %02d:%02d:%02d", y, mo, d, h, mi, s)
	if frac := m[7]; frac != "" {
		frac = (frac + "000000")[:6]
		if strings.Trim(frac, "0") != "" {
			text += "." + frac
		}
	}
	if tz := m[8]; tz != "" {
		if tz == "Z" {
			text += "+00:00"
		} else {
			hh, mm, _ := strings.Cut(tz[1:], ":")
			if mm == "" {
				mm = "00"
			}
			text += fmt.Sprintf("%c%02d:%s", tz[0], num(hh), mm)
		}
	}
	return DateTime{Text: text}, nil
}

func validDate(y, m, d int) bool {
	if y < 1 || m < 1 || m > 12 || d < 1 {
		return false
	}
	t := time.Date(y, time.Month(m), d, 0, 0, 0, 0, time.UTC)
	return t.Day() == d
}

// Truthy reports Python truthiness for a frontmatter value.
func Truthy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case int64:
		return t != 0
	case float64:
		return t != 0
	case string:
		return t != ""
	case []any:
		return len(t) > 0
	case *Map:
		return t != nil && len(t.Keys) > 0
	}
	return true
}

// Str renders a frontmatter value like Python's str().
func Str(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case Date:
		return t.String()
	case DateTime:
		return t.String()
	}
	return repr(v)
}

func repr(v any) string {
	switch t := v.(type) {
	case nil:
		return "None"
	case bool:
		if t {
			return "True"
		}
		return "False"
	case int64:
		return strconv.FormatInt(t, 10)
	case float64:
		return textutil.FloatRepr(t)
	case string:
		return textutil.Repr(t)
	case Date:
		return fmt.Sprintf("datetime.date(%d, %d, %d)", t.Y, t.M, t.D)
	case DateTime:
		return "datetime.datetime(" + t.Text + ")"
	case []any:
		parts := make([]string, len(t))
		for i, x := range t {
			parts[i] = repr(x)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case *Map:
		parts := make([]string, len(t.Keys))
		for i, k := range t.Keys {
			parts[i] = repr(k) + ": " + repr(t.Values[i])
		}
		return "{" + strings.Join(parts, ", ") + "}"
	}
	return fmt.Sprint(v)
}

// Strings returns the string items of a list value, in order.
func Strings(v any) []string {
	list, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, item := range list {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
