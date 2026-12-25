package golang

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// module is one version of a module.
type module struct{ path, version string }

type requirement struct {
	module
	// indirect: go wrote it, for a module that others bring.
	indirect bool
}

type replacement struct{ old, with module }

// local reports a directory of this machine: a replacement without a version.
func (r replacement) local() bool { return r.with.version == "" }

// modfile is what the lane reads of a go.mod or a go.work.
type modfile struct {
	module    string
	goVersion string
	toolchain string
	requires  []requirement
	replaces  []replacement
	uses      []string
}

// directives are the ones of go.mod and go.work, with whether the lane needs
// what they say. One that is not here makes the file unreadable: it could be a
// new way to name a module.
var directives = map[string]bool{"module": true, "go": true, "toolchain": true, "require": true, "replace": true, "use": true,
	"exclude": false, "retract": false, "tool": false, "godebug": false, "ignore": false}

// readModfile reads the format that go.mod and go.work share.
func readModfile(raw []byte) (*modfile, error) {
	m := &modfile{}
	block := ""
	number := 0
	for line := range strings.Lines(string(raw)) {
		number++
		words, comment, err := splitLine(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", number, err)
		}
		if len(words) == 0 {
			continue
		}
		verb := block
		if block == "" {
			verb, words = words[0].text, words[1:]
			if _, known := directives[verb]; !known {
				return nil, fmt.Errorf("line %d: the unknown directive %q", number, verb)
			}
			if len(words) == 1 && words[0].is("(") {
				block = verb
				continue
			}
		} else if len(words) == 1 && words[0].is(")") {
			block = ""
			continue
		}
		if directives[verb] {
			if err := m.add(verb, words, comment); err != nil {
				return nil, fmt.Errorf("line %d: %w", number, err)
			}
		}
	}
	if block != "" {
		return nil, errors.New("a block is not closed")
	}
	return m, nil
}

func (m *modfile) add(verb string, words []word, comment string) error {
	texts := make([]string, len(words))
	arrow := -1
	for i, w := range words {
		texts[i] = w.text
		if w.is("(") || w.is(")") {
			return errors.New("a parenthesis out of place")
		}
		if w.is("=>") {
			arrow = i
		}
	}
	count := func(n int) error {
		if len(texts) != n {
			return errors.New(verb + " with another number of words than go writes")
		}
		return nil
	}
	switch verb {
	case "module":
		// "module x // Deprecated: ..." has its comment apart.
		m.module = strings.Join(texts, " ")
		return count(1)
	case "go":
		m.goVersion = strings.Join(texts, " ")
		return count(1)
	case "toolchain":
		m.toolchain = strings.Join(texts, " ")
		return count(1)
	case "use":
		if err := count(1); err != nil {
			return err
		}
		m.uses = append(m.uses, texts[0])
	case "require":
		if err := count(2); err != nil {
			return err
		}
		first, _, _ := strings.Cut(strings.TrimSpace(comment), ";")
		m.requires = append(m.requires, requirement{module{texts[0], texts[1]}, strings.TrimSpace(first) == "indirect"})
	case "replace":
		pair := func(texts []string) (module, bool) {
			switch len(texts) {
			case 1:
				return module{path: texts[0]}, true
			case 2:
				return module{texts[0], texts[1]}, true
			}
			return module{}, false
		}
		if arrow < 0 {
			return errors.New("replace without =>")
		}
		old, okOld := pair(texts[:arrow])
		with, okWith := pair(texts[arrow+1:])
		if !okOld || !okWith {
			return count(-1)
		}
		if with.version == "" && !localPath(with.path) {
			return errors.New("a replacement without a version that is no directory")
		}
		m.replaces = append(m.replaces, replacement{old, with})
	}
	return nil
}

func localPath(path string) bool {
	return path == "." || path == ".." || strings.HasPrefix(path, "./") || strings.HasPrefix(path, "../") || strings.HasPrefix(path, "/")
}

// word is one token. quoted: a "(" in quotes is no parenthesis.
type word struct {
	text   string
	quoted bool
}

func (w word) is(token string) bool { return !w.quoted && w.text == token }

// splitLine separates the words of a line, and its comment without the
// slashes.
func splitLine(line string) (words []word, comment string, err error) {
	line = strings.TrimRight(line, "\r\n")
	for {
		line = strings.TrimLeft(line, " \t\r")
		switch {
		case line == "":
			return words, "", nil
		case strings.HasPrefix(line, "//"):
			return words, line[2:], nil
		case strings.HasPrefix(line, "/*"):
			return nil, "", errors.New("a comment go does not have")
		case line[0] == '"' || line[0] == '`':
			end := 1
			for end < len(line) && line[end] != line[0] {
				if line[0] == '"' && line[end] == '\\' {
					end++
				}
				end++
			}
			if end >= len(line) {
				return nil, "", errors.New("a string without its end")
			}
			text, err := strconv.Unquote(line[:end+1])
			if err != nil {
				return nil, "", errors.New("a string that cannot be read")
			}
			words, line = append(words, word{text, true}), line[end+1:]
		case line[0] == '(' || line[0] == ')' || line[0] == ',':
			words, line = append(words, word{text: line[:1]}), line[1:]
		default:
			end := 0
			for end < len(line) && !strings.ContainsRune(" \t\r(),\"`", rune(line[end])) && !strings.HasPrefix(line[end:], "//") {
				end++
			}
			words, line = append(words, word{text: line[:end]}), line[end:]
		}
	}
}

// resolved is the module that a requirement brings in, after the
// replacements. A replacement of one version wins over one of every version.
func resolved(m module, replaces []replacement) (with module, replaced, local bool) {
	for _, exact := range []bool{true, false} {
		for _, r := range replaces {
			if r.old.path == m.path && (exact && r.old.version == m.version || !exact && r.old.version == "") {
				return r.with, true, r.local()
			}
		}
	}
	return m, false, false
}

// readSums reads the content hashes of a go.sum or a go.work.sum: one for
// each module whose code go may fetch. The other lines are about go.mod files.
func readSums(raw []byte, into map[module]string) error {
	number := 0
	for line := range strings.Lines(string(raw)) {
		number++
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 3 {
			return fmt.Errorf("line %d has %d words, not 3", number, len(fields))
		}
		m := module{fields[0], fields[1]}
		if strings.HasSuffix(m.version, "/go.mod") || !strings.HasPrefix(fields[2], "h1:") {
			continue
		}
		if known, twice := into[m]; twice && known != fields[2] {
			// go takes either of the two.
			return fmt.Errorf("line %d gives %s@%s another hash than a line before it", number, m.path, m.version)
		}
		into[m] = fields[2]
	}
	return nil
}

// readVendored lists the modules of a vendor/modules.txt that have packages
// there.
func readVendored(raw []byte) (found []module, err error) {
	var current module
	for line := range strings.Lines(string(raw)) {
		line = strings.TrimRight(line, "\r\n")
		switch {
		case strings.HasPrefix(line, "## "):
		case strings.HasPrefix(line, "# "):
			left, right, replaced := strings.Cut(line[2:], " => ")
			fields := strings.Fields(left)
			if replaced {
				fields = strings.Fields(right)
			}
			current = module{}
			switch {
			case len(fields) == 2:
				current = module{fields[0], fields[1]}
			case len(fields) == 1 && (replaced && localPath(fields[0]) || !replaced):
			default:
				return nil, fmt.Errorf("the line %q", line)
			}
		case line != "" && current != module{}:
			found, current = append(found, current), module{}
		}
	}
	return found, nil
}

// escape writes a module path or version as the module cache does: "!a" for
// "A".
func escape(text string) string {
	var out strings.Builder
	for _, r := range text {
		if r >= 'A' && r <= 'Z' {
			out.WriteByte('!')
			r += 'a' - 'A'
		}
		out.WriteRune(r)
	}
	return out.String()
}
