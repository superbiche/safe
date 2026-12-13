package discovery

import (
	"errors"
	"regexp"
	"strings"
)

// Bash enables extended groups inside [[ ... == pattern ]] even with extglob
// off. Only nearest-config matching has these semantics. find's early prune
// and the patterns sent to Syft use their own glob dialects.
type group struct {
	op         byte
	choices    [][]token
	unfinished bool
}

type token struct {
	literal  byte
	wildcard byte
	class    *regexp.Regexp
	group    *group
}

func parseGroup(pattern string, depth int) (*group, int, error) {
	if depth > 128 {
		return nil, 0, errors.New("ignore pattern nested too deeply")
	}
	g := &group{op: '@'}
	var seq []token
	paren := 0
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		var t token
		switch {
		case depth > 0 && c == '(':
			// Literal parentheses inside an alternative protect its
			// separators, as in @((admin)|(internal)).
			paren++
			t.literal = c
		case paren > 0 && c == ')':
			paren--
			t.literal = c
		case depth > 0 && paren == 0 && (c == '|' || c == ')'):
			g.choices = append(g.choices, seq)
			seq = nil
			if c == ')' {
				return g, i + 1, nil
			}
			continue
		case c == '\\' && i+1 < len(pattern):
			i++
			t.literal = pattern[i]
		case strings.IndexByte("@!+*?", c) >= 0 && strings.HasPrefix(pattern[i+1:], "("):
			inner, n, err := parseGroup(pattern[i+2:], depth+1)
			if err != nil {
				return nil, 0, err
			}
			if inner == nil {
				if depth > 0 {
					return nil, 0, nil
				}
				// Bash matches an unfinished group literally, keeping
				// the meaning of completed groups before it.
				g.unfinished = true
				for ; i < len(pattern); i++ {
					seq = append(seq, token{literal: pattern[i]})
				}
				g.choices = append(g.choices, seq)
				return g, len(pattern), nil
			}
			inner.op = c
			t.group = inner
			i += n + 1
		case c == '*' || c == '?':
			t.wildcard = c
		case c == '[':
			if cls, n := bracket(pattern[i:]); n > 0 {
				t.class = regexp.MustCompile(cls)
				i += n - 1
			} else {
				t.literal = c
			}
		default:
			t.literal = c
		}
		seq = append(seq, t)
	}
	if depth != 0 {
		return nil, 0, nil
	}
	g.choices = append(g.choices, seq)
	return g, len(pattern), nil
}

// Keep possible end offsets instead of backtracking through combinations
// of alternatives. For repetitions, visit each new offset only once.
type offsets map[int]bool

type groupStart struct {
	group *group
	pos   int
}

// Local to one match. Nested repetitions or complements can ask the same
// group about the same start more than once.
type globMatch struct {
	name []rune
	memo map[groupStart]offsets
}

func (g *group) MatchString(s string) bool {
	name := []rune(s) // byteString gives one rune per original byte.
	start := offsets{0: true}
	for i, c := range name {
		if c == '/' {
			start[i+1] = true
		}
	}
	m := globMatch{name: name, memo: make(map[groupStart]offsets)}
	for i := range m.once(g, start) {
		if i == len(name) {
			return true
		}
		// In the two shell comparisons with a trailing /*, an
		// unclosed group absorbs that suffix as literal text too.
		if name[i] == '/' && (!g.unfinished || i+2 == len(name) && name[i+1] == '*') {
			return true
		}
	}
	return false
}

func (m *globMatch) once(g *group, start offsets) offsets {
	out := offsets{}
	for _, seq := range g.choices {
		at := start
		for _, t := range seq {
			if len(at) == 0 {
				break
			}
			at = m.advance(t, at)
		}
		for i := range at {
			out[i] = true
		}
	}
	return out
}

func (m *globMatch) ends(g *group, i int) offsets {
	key := groupStart{g, i}
	if cached := m.memo[key]; cached != nil {
		return cached
	}
	ends := m.once(g, offsets{i: true})
	if g.op == '!' {
		allowed := offsets{}
		for j := i; j <= len(m.name); j++ {
			if !ends[j] {
				allowed[j] = true
			}
		}
		ends = allowed
	}
	m.memo[key] = ends
	return ends
}

func (m *globMatch) advance(t token, start offsets) offsets {
	name := m.name
	out := offsets{}
	if g := t.group; g != nil {
		if g.op == '?' || g.op == '*' {
			for i := range start {
				out[i] = true
			}
		}
		for len(start) > 0 {
			next := offsets{}
			for i := range start {
				for j := range m.ends(g, i) {
					if !out[j] {
						next[j] = true
						out[j] = true
					}
				}
			}
			if g.op != '*' && g.op != '+' {
				break
			}
			start = next
		}
		return out
	}
	if t.wildcard == '*' {
		first := len(name)
		for i := range start {
			first = min(i, first)
		}
		for i := first; i <= len(name); i++ {
			out[i] = true
		}
		return out
	}
	for i := range start {
		if i == len(name) {
			continue
		}
		c := name[i]
		if t.wildcard == '?' || (t.class != nil && t.class.MatchString(string(c))) || (t.class == nil && rune(t.literal) == c) {
			out[i+1] = true
		}
	}
	return out
}
