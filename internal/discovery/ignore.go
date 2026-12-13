package discovery

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// The root configuration prunes the walk. The nearest configuration also
// filters individual files, relative to its own directory. Keep both tests:
// a nested configuration cannot bring a pruned directory back into scope.
type config struct {
	dir      string
	ignores  []matcher
	prune    []matcher
	byName   []matcher
	excludes []string
}

func readConfig(r io.Reader, dir, rel string) (*config, error) {
	c := &config{dir: dir}
	inIgnore := false
	reader := bufio.NewReader(r)
	for {
		line, err := reader.ReadString('\n')
		if err != nil && err != io.EOF {
			return nil, err
		}
		line, _, _ = strings.Cut(line, "#")
		line = strings.Trim(strings.ReplaceAll(line, "\x00", ""), " \t\r\n\v\f")
		switch line {
		case "ignore:":
			inIgnore = true
		case "ecosystems:", "scanners:":
			inIgnore = false
		default:
			if inIgnore && strings.HasPrefix(line, "-") {
				if p := strings.TrimLeft(line[1:], " \t\r\v\f"); p != "" {
					if err := c.addIgnore(rel, p); err != nil {
						return nil, err
					}
				}
			}
		}
		if err == io.EOF {
			return c, nil
		}
	}
}

func (c *config) addIgnore(rel, pattern string) error {
	rule, err := glob(pattern, true)
	if err != nil {
		return err
	}
	c.ignores = append(c.ignores, rule)
	if rel == "." {
		// The original find expression used -name for bare names and -path
		// relative to the target for patterns containing a slash.
		clean := strings.TrimSuffix(strings.TrimPrefix(pattern, "./"), "/")
		if clean != "" {
			rule, err := glob(clean, false)
			if err != nil {
				return err
			}
			c.prune = append(c.prune, rule)
			if !strings.Contains(clean, "/") {
				c.byName = append(c.byName, rule)
			}
		}
	}
	if x := syftPattern(rel, pattern); x != "" {
		c.excludes = append(c.excludes, x, x+"/**")
	}
	return nil
}

// The shell runs in the C locale. Map each non-ASCII byte to its own rune
// before matching, so ? consumes exactly one byte even on non-UTF-8 paths.
func byteString(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] < 128 {
			continue
		}
		var b strings.Builder
		b.WriteString(s[:i])
		for ; i < len(s); i++ {
			b.WriteRune(rune(s[i]))
		}
		return b.String()
	}
	return s
}

type matcher interface{ MatchString(string) bool }

func matches(patterns []matcher, rel string) bool {
	if len(patterns) == 0 {
		return false
	}
	rel = byteString(rel)
	for _, pattern := range patterns {
		if pattern.MatchString(rel) {
			return true
		}
	}
	return false
}

// Both find -path and Bash's [[ ... == pattern ]] let * and ? span a slash.
// Quote all non-glob text, including literal directory names such as pkg+1.
func glob(pattern string, anyDepth bool) (matcher, error) {
	if anyDepth && strings.Contains(pattern, "(") {
		if g, _, err := parseGroup(pattern, 0); g != nil || err != nil {
			return g, err
		}
	}

	var b strings.Builder
	b.WriteString("(?s)^")
	if anyDepth {
		b.WriteString("(?:.*/)?")
	}
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteByte('.')
		case '\\':
			if i+1 < len(pattern) {
				i++
			}
			b.WriteString(regexp.QuoteMeta(byteString(pattern[i : i+1])))
		case '[':
			if cls, n := bracket(pattern[i:]); n > 0 {
				b.WriteString(cls)
				i += n - 1
			} else {
				b.WriteString(`\[`)
			}
		default:
			b.WriteString(regexp.QuoteMeta(byteString(pattern[i : i+1])))
		}
	}
	b.WriteString("(?:/.*)?$")
	return regexp.Compile(b.String())
}

// A bracket expression can contain a leading ] or a POSIX class such as
// [:digit:]. An unmatched [ is a literal, as in the shell.
func bracket(s string) (string, int) {
	i := 1
	if i < len(s) && (s[i] == '!' || s[i] == '^') {
		i++
	}
	if i < len(s) && s[i] == ']' {
		i++
	}
	for ; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '[':
			if strings.HasPrefix(s[i:], "[:") {
				if n := strings.Index(s[i+2:], ":]"); n >= 0 {
					i += n + 3
				}
			}
		case ']':
			cls := bracketText(s[:i+1])
			if strings.HasPrefix(cls, "[!") {
				cls = "[^" + cls[2:]
			}
			if _, err := regexp.Compile(cls); err == nil {
				return cls, i + 1
			}
			return "", 0
		}
	}
	return "", 0
}

// Backslash quotes the next byte in a glob. Emit that byte literally so
// regexp cannot reinterpret it as a shorthand class such as \d or \s.
func bracketText(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			fmt.Fprintf(&b, `\x%02x`, s[i])
		} else {
			b.WriteRune(rune(s[i]))
		}
	}
	return b.String()
}

var escape = strings.NewReplacer(`\`, `\\`, "*", `\*`, "?", `\?`, "[", `\[`, "]", `\]`, "{", `\{`, "}", `\}`)

// Syft accepts ./, */ and **/ prefixes. Anchor the directory containing the
// configuration and keep the authored glob intact below that directory.
func syftPattern(rel, pattern string) string {
	p := strings.TrimSuffix(pattern, "/")
	prefix := "./"
	switch {
	case strings.HasPrefix(p, "./"):
		p = p[2:]
	case strings.HasPrefix(p, "*/"), strings.HasPrefix(p, "**/"):
		prefix = ""
	case !strings.Contains(p, "/"):
		prefix = "**/"
	}
	if p == "" {
		return ""
	}
	if rel == "." {
		return prefix + p
	}
	return "./" + escape.Replace(rel) + "/" + strings.TrimPrefix(prefix, "./") + p
}
