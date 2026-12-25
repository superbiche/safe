// Package yamlsubset reads the YAML that package managers write in their
// lockfiles and that people write in their settings: pnpm-lock.yaml,
// pnpm-workspace.yaml, yarn.lock, .yarnrc.yml.
//
// It reads less than YAML on purpose. Two readers that disagree on a file are
// a hole in a gate, and YAML readers disagree on its rare forms. So an anchor,
// an alias, a tag, a merge key, a repeated key, a tab in the indentation and a
// plain or quoted scalar that goes on over several lines are errors, never a
// guess. A caller treats an error as a file safe cannot judge.
//
// A scalar keeps its text. Nothing is turned into a number or a date: a caller
// that wants a boolean asks for one.
package yamlsubset

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Kind is what a node is.
type Kind int

const (
	Null Kind = iota
	Scalar
	Map
	List
)

// Node is one value of a document. A nil *Node reads as an absent one.
type Node struct {
	Kind Kind
	// Text is a scalar's text, and Quoted whether it was written in quotes or
	// as a block: true and "true" are not the same to a package manager.
	Text   string
	Quoted bool
	// Keys are a map's keys in the order of the file.
	Keys  []string
	Items []*Node
	// Line is where the node starts, from 1.
	Line int

	fields map[string]*Node
}

// Get walks maps by their keys. It returns nil where one is absent.
func (n *Node) Get(path ...string) *Node {
	for _, key := range path {
		if n == nil || n.Kind != Map {
			return nil
		}
		n = n.fields[key]
	}
	return n
}

// String is the text of a scalar, empty for anything else.
func (n *Node) String() string {
	if n == nil || n.Kind != Scalar {
		return ""
	}
	return n.Text
}

// Bool reads the two booleans every YAML version agrees on.
func (n *Node) Bool() (value, ok bool) {
	if n == nil || n.Kind != Scalar || n.Quoted || n.Text != "true" && n.Text != "false" {
		return false, false
	}
	return n.Text == "true", true
}

// Empty reports an absent node, a null, and a map or a list that holds nothing.
func (n *Node) Empty() bool {
	return n == nil || n.Kind == Null || n.Kind != Scalar && len(n.Keys)+len(n.Items) == 0
}

// Strings are the texts of a list of scalars.
func (n *Node) Strings() (texts []string, ok bool) {
	if n == nil || n.Kind != List {
		return nil, false
	}
	for _, item := range n.Items {
		if item.Kind != Scalar {
			return nil, false
		}
		texts = append(texts, item.Text)
	}
	return texts, true
}

const (
	maxSize  = 256 << 20
	maxDepth = 64
)

type parser struct {
	lines []string
	// at is the line being read, and depth how many collections are open.
	at, depth int
}

// failure unwinds the parser to Parse.
type failure struct{ error }

func (p *parser) fail(format string, args ...any) {
	panic(failure{fmt.Errorf("line %d: %s", p.at+1, fmt.Sprintf(format, args...))})
}

// Parse reads the documents of a file. An empty document is a null node.
func Parse(raw []byte) (documents []*Node, err error) {
	switch {
	case len(raw) > maxSize:
		return nil, fmt.Errorf("the file is larger than %d bytes", maxSize)
	case !utf8.Valid(raw):
		return nil, fmt.Errorf("the file is not UTF-8")
	case strings.HasPrefix(string(raw), "\uFEFF"):
		return nil, fmt.Errorf("the file starts with a byte-order mark")
	}
	defer func() {
		switch caught := recover().(type) {
		case nil:
		case failure:
			documents, err = nil, caught.error
		default:
			panic(caught)
		}
	}()
	p := &parser{lines: strings.Split(string(raw), "\n")}
	for i, line := range p.lines {
		p.at = i
		line = strings.TrimSuffix(line, "\r")
		if at := strings.IndexFunc(line, func(r rune) bool {
			return r < 0x20 && r != '\t' || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029
		}); at >= 0 {
			p.fail("a control character")
		}
		p.lines[i] = line
	}
	p.at = 0
	for {
		opened := p.marker("---")
		if opened {
			p.at++
		} else if len(documents) > 0 {
			break
		}
		document := &Node{Line: p.at + 1}
		if p.more() && !p.marker("---") {
			document = p.block(p.indent())
		}
		if p.more() && !p.marker("---") {
			p.fail("text that does not belong to the value above it")
		}
		documents = append(documents, document)
		if !p.more() {
			break
		}
	}
	return documents, nil
}

// more skips what holds nothing and reports whether a line is left.
func (p *parser) more() bool {
	for ; p.at < len(p.lines); p.at++ {
		text := strings.TrimLeft(p.lines[p.at], " ")
		switch {
		case strings.TrimSpace(text) == "", text[0] == '#':
		case text[0] == '\t':
			p.fail("a tab in the indentation")
		case p.lines[p.at][0] == '%', p.lines[p.at] == "..." || strings.HasPrefix(p.lines[p.at], "... ") || strings.HasPrefix(p.lines[p.at], "...\t"):
			p.fail("a directive or an end mark")
		default:
			return true
		}
	}
	return false
}

func (p *parser) marker(mark string) bool {
	if !p.more() {
		return false
	}
	line := p.lines[p.at]
	if strings.HasPrefix(line, mark) && strings.TrimSpace(line) != mark && (line[3] == ' ' || line[3] == '\t') {
		p.fail("a document that starts on the line of its mark")
	}
	return strings.TrimRight(line, " \t") == mark
}

func (p *parser) indent() int {
	line := p.lines[p.at]
	return len(line) - len(strings.TrimLeft(line, " "))
}

func (p *parser) enter() {
	if p.depth++; p.depth > maxDepth {
		p.fail("values nested deeper than %d", maxDepth)
	}
}

func isItem(text string) bool { return text == "-" || strings.HasPrefix(text, "- ") }

// block reads the value whose first line is at indent.
func (p *parser) block(indent int) *Node {
	p.enter()
	defer func() { p.depth-- }()
	text := p.lines[p.at][indent:]
	if isItem(text) {
		return p.list(indent)
	}
	if _, _, ok := p.key(text); ok || strings.HasPrefix(text, "? ") {
		return p.mapping(indent)
	}
	return p.value(text, indent-1)
}

func (p *parser) list(indent int) *Node {
	node := &Node{Kind: List, Line: p.at + 1}
	for p.more() && p.indent() == indent && !p.marker("---") {
		text := p.lines[p.at][indent:]
		if !isItem(text) {
			break
		}
		rest := strings.TrimLeft(text[1:], " ")
		if strings.HasPrefix(rest, "\t") {
			p.fail("a tab in the indentation")
		}
		if rest == "" || rest[0] == '#' {
			node.Items = append(node.Items, p.below(indent, false))
			continue
		}
		node.Items = append(node.Items, p.inline(rest))
	}
	p.dedent(indent)
	return node
}

// inline reads a block that starts at the end of a line: rest. Its other lines
// start where rest does.
func (p *parser) inline(rest string) *Node {
	inner := len(p.lines[p.at]) - len(rest)
	p.lines[p.at] = strings.Repeat(" ", inner) + rest
	return p.block(inner)
}

// dedent holds what follows a collection to an indentation that is open.
func (p *parser) dedent(indent int) {
	if p.more() && p.indent() > indent {
		p.fail("a line that is indented more than the ones it follows")
	}
}

func (p *parser) mapping(indent int) *Node {
	node := &Node{Kind: Map, Line: p.at + 1, fields: map[string]*Node{}}
	for p.more() && p.indent() == indent && !p.marker("---") {
		text := p.lines[p.at][indent:]
		var key, rest string
		long, isLong := strings.CutPrefix(text, "? ")
		if isLong {
			key, rest = p.longKey(strings.TrimLeft(long, " "), indent)
		} else {
			var ok bool
			if key, rest, ok = p.key(text); !ok {
				p.fail("a line that is not a key and its value")
			}
		}
		if key == "<<" {
			p.fail("a merge key")
		}
		if _, repeated := node.fields[key]; repeated {
			p.fail("the key %s is repeated", strconv.Quote(key))
		}
		var value *Node
		switch {
		case rest == "" || rest[0] == '#':
			value = p.below(indent, true)
		case isLong:
			// The value is a block of its own, as an item of a list is.
			value = p.inline(rest)
		default:
			value = p.value(rest, indent)
		}
		node.Keys = append(node.Keys, key)
		node.fields[key] = value
	}
	p.dedent(indent)
	return node
}

// longKey reads "? key" and the ": value" below it, which writers use for a
// key of more than 1024 characters.
func (p *parser) longKey(text string, indent int) (key, rest string) {
	if text == "" {
		p.fail("a key that is not on its line")
	}
	if text[0] == '\t' {
		p.fail("a tab in the indentation")
	}
	node, after := p.scalar(text, false)
	p.ends(after)
	p.at++
	if !p.more() || p.indent() != indent || !strings.HasPrefix(p.lines[p.at][indent:]+" ", ": ") {
		p.fail("a key without a value")
	}
	rest = strings.TrimLeft(p.lines[p.at][indent+1:], " ")
	if strings.HasPrefix(rest, "\t") {
		p.fail("a tab in the indentation")
	}
	return node.Text, rest
}

// below reads the value under a line that has none. A list may start at the
// indentation of the key it belongs to.
func (p *parser) below(indent int, inMap bool) *Node {
	node := &Node{Line: p.at + 1}
	p.at++
	if !p.more() || p.marker("---") {
		return node
	}
	inner := p.indent()
	if inner > indent || inMap && inner == indent && isItem(p.lines[p.at][inner:]) {
		return p.block(inner)
	}
	return node
}

// key splits a line into its key and what follows the colon.
func (p *parser) key(text string) (key, rest string, ok bool) {
	if text[0] == '"' || text[0] == '\'' {
		node, after := p.scalar(text, false)
		if after = strings.TrimLeft(after, " \t"); after != ":" && !strings.HasPrefix(after, ": ") && !strings.HasPrefix(after, ":\t") {
			return "", "", false
		}
		return node.Text, strings.TrimLeft(after[1:], " \t"), true
	}
	if text[0] == '[' || text[0] == '{' {
		return "", "", false
	}
	for i := 0; i < len(text); i++ {
		switch {
		case text[i] == '#' && i > 0 && (text[i-1] == ' ' || text[i-1] == '\t'):
			return "", "", false
		case text[i] == ':' && (i+1 == len(text) || text[i+1] == ' ' || text[i+1] == '\t'):
			key = strings.TrimRight(text[:i], " \t")
			if key == "" {
				p.fail("a key without a name")
			}
			p.plainStart(key)
			return key, strings.TrimLeft(text[i+1:], " \t"), true
		}
	}
	return "", "", false
}

// plainStart refuses the characters that give a scalar another meaning.
func (p *parser) plainStart(text string) {
	if strings.ContainsRune("&*!|>%@`,]}", rune(text[0])) {
		p.fail("a value that starts with %q", text[:1])
	}
	if (text[0] == '?' || text[0] == '-' || text[0] == ':') && (len(text) == 1 || text[1] == ' ' || text[1] == '\t') {
		p.fail("a value that starts with %q", text[:1])
	}
}

// value reads what is on the line of its key, or alone on its line, and moves
// to the next line. indent is that of the collection it is in.
func (p *parser) value(text string, indent int) *Node {
	var node *Node
	switch text[0] {
	case '|', '>':
		return p.literal(text, indent)
	case '[', '{':
		line := p.at + 1
		var rest string
		node, rest = p.flow(text)
		node.Line = line
		p.ends(rest)
	default:
		var rest string
		node, rest = p.scalar(text, false)
		p.ends(rest)
	}
	p.at++
	if p.more() && p.indent() > indent && indent >= 0 && !p.marker("---") {
		p.fail("a value that goes on over several lines")
	}
	return node
}

func (p *parser) ends(rest string) {
	trimmed := strings.TrimLeft(rest, " \t")
	if trimmed != "" && (trimmed[0] != '#' || trimmed == rest) {
		p.fail("text after a value")
	}
}

// scalar reads one scalar and returns what follows it.
func (p *parser) scalar(text string, inFlow bool) (*Node, string) {
	node := &Node{Kind: Scalar, Line: p.at + 1}
	switch text[0] {
	case '\'':
		node.Quoted = true
		var b strings.Builder
		for i := 1; i < len(text); i++ {
			if text[i] != '\'' {
				b.WriteByte(text[i])
				continue
			}
			if i+1 < len(text) && text[i+1] == '\'' {
				b.WriteByte('\'')
				i++
				continue
			}
			node.Text = b.String()
			return node, text[i+1:]
		}
		p.fail("a quote that does not end on its line")
	case '"':
		node.Quoted = true
		for i := 1; i < len(text); i++ {
			switch text[i] {
			case '\\':
				i++
			case '"':
				node.Text = p.unescape(text[1:i])
				return node, text[i+1:]
			}
		}
		p.fail("a quote that does not end on its line")
	}
	end := len(text)
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c == '#' && i > 0 && (text[i-1] == ' ' || text[i-1] == '\t') || inFlow && strings.IndexByte(",[]{}", c) >= 0 {
			end = i
			break
		}
		if c == ':' && (i+1 == len(text) || text[i+1] == ' ' || text[i+1] == '\t' || inFlow && strings.IndexByte(",[]{}", text[i+1]) >= 0) {
			if !inFlow {
				p.fail("a second key on one line")
			}
			end = i
			break
		}
	}
	node.Text = strings.TrimRight(text[:end], " \t")
	if node.Text == "" {
		p.fail("a value that is missing")
	}
	p.plainStart(node.Text)
	rest := text[len(node.Text):]
	switch node.Text {
	case "~", "null", "Null", "NULL":
		node.Kind, node.Text = Null, ""
	}
	return node, rest
}

// unescape reads the escapes that writers use in a double-quoted scalar.
func (p *parser) unescape(text string) string {
	if !strings.Contains(text, `\`) {
		return text
	}
	var b strings.Builder
	for text != "" {
		if text[0] != '\\' {
			at := strings.IndexByte(text, '\\')
			if at < 0 {
				at = len(text)
			}
			b.WriteString(text[:at])
			text = text[at:]
			continue
		}
		digits := map[byte]int{'x': 2, 'u': 4, 'U': 8}[text[1]]
		if digits > 0 {
			code, err := strconv.ParseUint(text[2:min(2+digits, len(text))], 16, 32)
			if err != nil || len(text) < 2+digits || !utf8.ValidRune(rune(code)) {
				p.fail("an escape that names no character")
			}
			b.WriteRune(rune(code))
			text = text[2+digits:]
			continue
		}
		at := strings.IndexByte(`0abtnvfre "/\`, text[1])
		if at < 0 {
			p.fail("an escape %q", text[:2])
		}
		b.WriteByte("\x00\a\b\t\n\v\f\r\x1b \"/\\"[at])
		text = text[2:]
	}
	return b.String()
}

// flow reads a [list] or a {map}, which may go on over several lines.
func (p *parser) flow(text string) (*Node, string) {
	p.enter()
	defer func() { p.depth-- }()
	node := &Node{Kind: List, Line: p.at + 1}
	end := byte(']')
	if text[0] == '{' {
		node.Kind, node.fields, end = Map, map[string]*Node{}, '}'
	}
	text = p.next(text[1:])
	for text[0] != end {
		var item *Node
		if text[0] == '[' || text[0] == '{' {
			if node.Kind == Map {
				p.fail("a key that is a collection")
			}
			item, text = p.flow(text)
		} else {
			item, text = p.scalar(text, true)
		}
		text = p.next(text)
		if node.Kind == Map {
			key := item.Text
			if text[0] != ':' || item.Kind != Scalar {
				p.fail("a key without a value")
			}
			if key == "<<" {
				p.fail("a merge key")
			}
			if _, repeated := node.fields[key]; repeated {
				p.fail("the key %s is repeated", strconv.Quote(key))
			}
			switch text = p.next(text[1:]); text[0] {
			case '[', '{':
				item, text = p.flow(text)
			case ',', end:
				item = &Node{Line: p.at + 1}
			default:
				item, text = p.scalar(text, true)
			}
			text = p.next(text)
			node.Keys = append(node.Keys, key)
			node.fields[key] = item
		} else {
			node.Items = append(node.Items, item)
		}
		switch text[0] {
		case ',':
			text = p.next(text[1:])
		case end:
		default:
			p.fail("a collection without a comma between its values")
		}
	}
	return node, text[1:]
}

// next is what follows in a flow collection, on this line or on a later one.
func (p *parser) next(text string) string {
	for {
		trimmed := strings.TrimLeft(text, " \t")
		if trimmed != "" && (trimmed[0] != '#' || trimmed == text) {
			return trimmed
		}
		if p.at++; p.at == len(p.lines) {
			p.at--
			p.fail("a collection that does not end")
		}
		if text = p.lines[p.at]; strings.HasPrefix(text, "---") {
			p.fail("a collection that does not end")
		}
		text = " " + text
	}
}

// literal reads a block scalar. Its folding is that of the two styles; the
// text only ever ends in a message, never in a decision.
func (p *parser) literal(text string, indent int) *Node {
	node := &Node{Kind: Scalar, Quoted: true, Line: p.at + 1}
	style, chomp := text[0], byte(0)
	head := text[1:]
	if at := strings.IndexByte(head, '#'); at > 0 && (head[at-1] == ' ' || head[at-1] == '\t') {
		head = head[:at]
	}
	switch head = strings.TrimSpace(head); head {
	case "":
	case "-", "+":
		chomp = head[0]
	default:
		p.fail("a block with an indentation of its own")
	}
	var lines []string
	inner := -1
	for p.at++; p.at < len(p.lines); p.at++ {
		line := p.lines[p.at]
		if strings.Trim(line, " ") == "" {
			lines = append(lines, "")
			continue
		}
		at := len(line) - len(strings.TrimLeft(line, " "))
		if inner < 0 {
			inner = at
		}
		if at <= indent || at < inner {
			break
		}
		lines = append(lines, line[inner:])
	}
	trailing := len(lines)
	for trailing > 0 && lines[trailing-1] == "" {
		trailing--
	}
	glue := "\n"
	if style == '>' {
		glue = " "
	}
	node.Text = strings.Join(lines[:trailing], glue)
	if chomp != '-' && trailing > 0 {
		node.Text += "\n"
	}
	return node
}
