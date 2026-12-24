// Package tomlread reads TOML 1.0: the manifests and lockfiles of uv and Cargo.
//
// A file of a project is hostile until it is judged, and safe must read in it
// what the package manager reads. So the reader takes the whole language and
// fails on everything else: a key given twice, a table opened twice, bytes
// after a value. It never guesses, since a guess is a file that safe and the
// manager read differently.
package tomlread

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Table is a TOML table. A value is a string, an int64, a float64, a bool, a
// Date, a []any or a Table.
type Table map[string]any

// Date is a date, a time or both, as written.
type Date string

// maxDepth ends a document that nests to exhaust the stack.
const maxDepth = 64

// Parse reads one document.
func Parse(raw []byte) (Table, error) {
	if !utf8.Valid(raw) {
		return nil, errors.New("it is not UTF-8")
	}
	text := strings.TrimPrefix(string(raw), "\ufeff")
	p := &parser{text: strings.ReplaceAll(text, "\r\n", "\n"), root: newNode()}
	if err := p.document(); err != nil {
		return nil, fmt.Errorf("line %d: %w", 1+strings.Count(p.text[:min(p.at, len(p.text))], "\n"), err)
	}
	return p.root.table(), nil
}

// Table is the table under a path of keys, nil when there is none.
func (t Table) Table(path ...string) Table {
	for _, key := range path {
		next, ok := t[key].(Table)
		if !ok {
			return nil
		}
		t = next
	}
	return t
}

// Text is the string under a key, empty when there is none.
func (t Table) Text(key string) string {
	text, _ := t[key].(string)
	return text
}

// Tables is the list of tables under a key. whole is false when the key holds
// something else.
func (t Table) Tables(key string) (list []Table, whole bool) {
	value, there := t[key]
	if !there {
		return nil, true
	}
	items, ok := value.([]any)
	if !ok {
		return nil, false
	}
	for _, item := range items {
		table, ok := item.(Table)
		if !ok {
			return nil, false
		}
		list = append(list, table)
	}
	return list, true
}

// Strings is the list of strings under a key. whole is false when the key
// holds something else.
func (t Table) Strings(key string) (list []string, whole bool) {
	value, there := t[key]
	if !there {
		return nil, true
	}
	items, ok := value.([]any)
	if !ok {
		return nil, false
	}
	for _, item := range items {
		text, ok := item.(string)
		if !ok {
			return nil, false
		}
		list = append(list, text)
	}
	return list, true
}

// node is a table while it is read. How it came to be decides what may still
// be added to it.
type node struct {
	values map[string]any // a value, a *node or a *nodes
	// opened by its own [header]; dotted by a key of another table; closed is
	// an inline table, which nothing extends.
	opened, dotted, closed bool
}

// nodes is an array of tables.
type nodes struct{ list []*node }

func newNode() *node { return &node{values: map[string]any{}} }

func (n *node) table() Table {
	out := make(Table, len(n.values))
	for key, value := range n.values {
		out[key] = plain(value)
	}
	return out
}

func plain(value any) any {
	switch value := value.(type) {
	case *node:
		return value.table()
	case *nodes:
		list := make([]any, len(value.list))
		for i, item := range value.list {
			list[i] = item.table()
		}
		return list
	case []any:
		list := make([]any, len(value))
		for i, item := range value {
			list[i] = plain(item)
		}
		return list
	}
	return value
}

type parser struct {
	text string
	at   int
	root *node
}

func (p *parser) peek() byte {
	if p.at < len(p.text) {
		return p.text[p.at]
	}
	return 0
}

func (p *parser) has(prefix string) bool { return strings.HasPrefix(p.text[p.at:], prefix) }

func (p *parser) take(prefix string) bool {
	if !p.has(prefix) {
		return false
	}
	p.at += len(prefix)
	return true
}

func (p *parser) spaces() {
	for p.peek() == ' ' || p.peek() == '\t' {
		p.at++
	}
}

// comment passes a comment, up to its line break.
func (p *parser) comment() error {
	if p.peek() != '#' {
		return nil
	}
	for ; p.at < len(p.text) && p.text[p.at] != '\n'; p.at++ {
		if control(p.text[p.at]) {
			return errors.New("a control character in a comment")
		}
	}
	return nil
}

func control(c byte) bool { return c < 0x20 && c != '\t' || c == 0x7f }

// blank passes spaces, comments and line breaks.
func (p *parser) blank() error {
	for {
		p.spaces()
		if err := p.comment(); err != nil {
			return err
		}
		if p.peek() != '\n' || p.at >= len(p.text) {
			return nil
		}
		p.at++
	}
}

func (p *parser) endOfLine() error {
	p.spaces()
	if err := p.comment(); err != nil {
		return err
	}
	if p.at < len(p.text) && !p.take("\n") {
		return errors.New("more text after a value")
	}
	return nil
}

func (p *parser) document() error {
	current := p.root
	for {
		if err := p.blank(); err != nil {
			return err
		}
		if p.at >= len(p.text) {
			return nil
		}
		var err error
		switch {
		case p.take("[["):
			current, err = p.header("]]")
		case p.take("["):
			current, err = p.header("]")
		default:
			err = p.pair(current, 0)
		}
		if err == nil {
			err = p.endOfLine()
		}
		if err != nil {
			return err
		}
	}
}

func (p *parser) header(end string) (*node, error) {
	path, err := p.keys()
	if err != nil {
		return nil, err
	}
	if !p.take(end) {
		return nil, errors.New("a table header without its end")
	}
	n := p.root
	for _, key := range path[:len(path)-1] {
		switch next := n.values[key].(type) {
		case nil:
			child := newNode()
			n.values[key], n = child, child
		case *node:
			if next.closed {
				return nil, fmt.Errorf("%q is an inline table", key)
			}
			n = next
		case *nodes:
			n = next.list[len(next.list)-1]
		default:
			return nil, fmt.Errorf("%q is not a table", key)
		}
	}
	last := path[len(path)-1]
	child := newNode()
	if end == "]]" {
		switch there := n.values[last].(type) {
		case nil:
			n.values[last] = &nodes{list: []*node{child}}
		case *nodes:
			there.list = append(there.list, child)
		default:
			return nil, fmt.Errorf("%q is there twice", last)
		}
		return child, nil
	}
	switch there := n.values[last].(type) {
	case nil:
		n.values[last] = child
	case *node:
		if there.opened || there.dotted || there.closed {
			return nil, fmt.Errorf("the table %q is there twice", last)
		}
		child = there
	default:
		return nil, fmt.Errorf("%q is there twice", last)
	}
	child.opened = true
	return child, nil
}

// pair reads "key = value" into a table.
func (p *parser) pair(into *node, depth int) error {
	path, err := p.keys()
	if err != nil {
		return err
	}
	if !p.take("=") {
		return errors.New("a key without a value")
	}
	p.spaces()
	value, err := p.value(depth)
	if err != nil {
		return err
	}
	for _, key := range path[:len(path)-1] {
		switch next := into.values[key].(type) {
		case nil:
			child := newNode()
			child.dotted = true
			into.values[key], into = child, child
		case *node:
			// Only the keys of one table make a dotted one.
			if !next.dotted {
				return fmt.Errorf("the table %q is there twice", key)
			}
			into = next
		default:
			return fmt.Errorf("%q is not a table", key)
		}
	}
	last := path[len(path)-1]
	if _, there := into.values[last]; there {
		return fmt.Errorf("%q is there twice", last)
	}
	into.values[last] = value
	return nil
}

// keys reads a key, in its parts.
func (p *parser) keys() (path []string, err error) {
	for {
		p.spaces()
		var key string
		switch c := p.peek(); {
		case c == '"' && !p.has(`"""`):
			key, err = p.basic()
		case c == '\'' && !p.has(`'''`):
			key, err = p.literal()
		default:
			from := p.at
			for bare(p.peek()) {
				p.at++
			}
			if key = p.text[from:p.at]; key == "" {
				err = errors.New("a line that is neither a key nor a table")
			}
		}
		if err != nil {
			return nil, err
		}
		if path = append(path, key); len(path) > maxDepth {
			return nil, errors.New("a key of too many parts")
		}
		p.spaces()
		if !p.take(".") {
			return path, nil
		}
	}
}

func bare(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

func (p *parser) value(depth int) (any, error) {
	if depth > maxDepth {
		return nil, errors.New("values nested too deep")
	}
	switch c := p.peek(); {
	case p.has(`"""`):
		return p.long(`"""`, true)
	case p.has(`'''`):
		return p.long(`'''`, false)
	case c == '"':
		return p.basic()
	case c == '\'':
		return p.literal()
	case c == '[':
		return p.array(depth)
	case c == '{':
		return p.inline(depth)
	}
	return p.scalar()
}

func (p *parser) literal() (string, error) {
	from := p.at + 1
	for p.at = from; p.at < len(p.text) && p.text[p.at] != '\''; p.at++ {
		if control(p.text[p.at]) {
			return "", errors.New("a string without its end on the line")
		}
	}
	if p.at >= len(p.text) {
		return "", errors.New("a string without its end")
	}
	p.at++
	return p.text[from : p.at-1], nil
}

func (p *parser) basic() (string, error) {
	var out strings.Builder
	for p.at++; p.at < len(p.text); {
		switch c := p.text[p.at]; {
		case c == '"':
			p.at++
			return out.String(), nil
		case c == '\\':
			if err := p.escape(&out); err != nil {
				return "", err
			}
		case control(c):
			return "", errors.New("a string without its end on the line")
		default:
			out.WriteByte(c)
			p.at++
		}
	}
	return "", errors.New("a string without its end")
}

// long reads a string over several lines. Its end takes up to two more quotes,
// which are its own.
func (p *parser) long(quote string, escapes bool) (string, error) {
	p.at += 3
	p.take("\n")
	var out strings.Builder
	for p.at < len(p.text) {
		c := p.text[p.at]
		switch {
		case p.has(quote):
			p.at += 3
			for range 2 {
				if p.at < len(p.text) && p.text[p.at] == quote[0] {
					out.WriteByte(quote[0])
					p.at++
				}
			}
			return out.String(), nil
		case c == '\\' && escapes:
			if p.joined() {
				continue
			}
			if err := p.escape(&out); err != nil {
				return "", err
			}
		case control(c) && c != '\n':
			return "", errors.New("a control character in a string")
		default:
			out.WriteByte(c)
			p.at++
		}
	}
	return "", errors.New("a string without its end")
}

// joined passes a backslash at the end of a line, with the white space after
// it.
func (p *parser) joined() bool {
	rest := strings.TrimLeft(p.text[p.at+1:], " \t")
	if !strings.HasPrefix(rest, "\n") {
		return false
	}
	p.at = len(p.text) - len(strings.TrimLeft(rest, " \t\n"))
	return true
}

var escapes = map[byte]string{'b': "\b", 't': "\t", 'n': "\n", 'f': "\f", 'r': "\r", '"': `"`, '\\': `\`}

func (p *parser) escape(out *strings.Builder) error {
	if p.at+1 >= len(p.text) {
		return errors.New("a string without its end")
	}
	c := p.text[p.at+1]
	p.at += 2
	if text, ok := escapes[c]; ok {
		out.WriteString(text)
		return nil
	}
	digits := map[byte]int{'u': 4, 'U': 8}[c]
	if digits == 0 || p.at+digits > len(p.text) {
		return errors.New("an escape TOML does not have")
	}
	code, err := strconv.ParseUint(p.text[p.at:p.at+digits], 16, 32)
	if err != nil || code > utf8.MaxRune || !utf8.ValidRune(rune(code)) {
		return errors.New("an escape that is no character")
	}
	out.WriteRune(rune(code))
	p.at += digits
	return nil
}

func (p *parser) array(depth int) (any, error) {
	p.at++
	list := []any{}
	for {
		if err := p.blank(); err != nil {
			return nil, err
		}
		if p.take("]") {
			return list, nil
		}
		value, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		list = append(list, value)
		if err := p.blank(); err != nil {
			return nil, err
		}
		if !p.take(",") && p.peek() != ']' {
			return nil, errors.New("a list without its end")
		}
	}
}

func (p *parser) inline(depth int) (any, error) {
	p.at++
	n := newNode()
	p.spaces()
	if !p.take("}") {
		for {
			if err := p.pair(n, depth+1); err != nil {
				return nil, err
			}
			p.spaces()
			if p.take("}") {
				break
			}
			if !p.take(",") {
				return nil, errors.New("an inline table without its end")
			}
		}
	}
	n.close()
	return n, nil
}

// close keeps later lines from adding to an inline table or to what is in it.
func (n *node) close() {
	n.closed, n.dotted = true, false
	for _, value := range n.values {
		if child, ok := value.(*node); ok {
			child.close()
		}
	}
}

var (
	decimal = regexp.MustCompile(`\A[+-]?(?:0|[1-9](?:_?[0-9])*)\z`)
	based   = regexp.MustCompile(`\A0(?:x[0-9A-Fa-f](?:_?[0-9A-Fa-f])*|o[0-7](?:_?[0-7])*|b[01](?:_?[01])*)\z`)
	float   = regexp.MustCompile(`\A[+-]?(?:0|[1-9](?:_?[0-9])*)(?:\.[0-9](?:_?[0-9])*)?(?:[eE][+-]?[0-9](?:_?[0-9])*)?\z`)
	date    = regexp.MustCompile(`\A[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])\z`)
	moment  = regexp.MustCompile(`\A(?:[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])[Tt ])?(?:[01][0-9]|2[0-3]):[0-5][0-9]:(?:[0-5][0-9]|60)(?:\.[0-9]+)?(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])?\z`)
)

func (p *parser) scalar() (any, error) {
	from := p.at
	for p.at < len(p.text) && !strings.ContainsRune(" \t\n,]}#", rune(p.text[p.at])) {
		p.at++
	}
	word := p.text[from:p.at]
	// One space can stand between a date and its time.
	if date.MatchString(word) && p.peek() == ' ' && p.at+1 < len(p.text) && p.text[p.at+1] >= '0' && p.text[p.at+1] <= '9' {
		for p.at++; p.at < len(p.text) && !strings.ContainsRune(" \t\n,]}#", rune(p.text[p.at])); {
			p.at++
		}
		word = p.text[from:p.at]
	}
	digits := strings.ReplaceAll(word, "_", "")
	switch {
	case word == "true", word == "false":
		return word == "true", nil
	case word == "inf", word == "+inf":
		return math.Inf(1), nil
	case word == "-inf":
		return math.Inf(-1), nil
	case word == "nan", word == "+nan", word == "-nan":
		return math.NaN(), nil
	case decimal.MatchString(word), based.MatchString(word):
		base := 10
		if based.MatchString(word) {
			base = 0
		}
		number, err := strconv.ParseInt(digits, base, 64)
		if err != nil {
			return nil, errors.New("a number that is too large")
		}
		return number, nil
	case float.MatchString(word):
		number, err := strconv.ParseFloat(digits, 64)
		if err != nil && !errors.Is(err, strconv.ErrRange) {
			return nil, errors.New("a number that cannot be read")
		}
		return number, nil
	case date.MatchString(word):
		return Date(word), nil
	case moment.MatchString(word):
		// A time alone has no offset.
		if word[2] == ':' && strings.ContainsAny(word, "Zz+-") {
			break
		}
		return Date(word), nil
	}
	return nil, errors.New("a value that is none of TOML's")
}
