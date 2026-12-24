package misegate

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// stub is what a tool stub (mise tool-stub FILE) asks mise to install: the
// file names a tool, and mise installs it at the first run.
type stub struct {
	tool, version string
	options       []string // every other key: mise reads them as tool options
	download      bool     // the file carries its own URLs
	readable      bool
}

var (
	stubKey    = regexp.MustCompile(`\A([A-Za-z0-9_-]+)\s*=\s*(.*)\z`)
	stubTable  = regexp.MustCompile(`\A\[([^\[\]]+)\]\s*(?:#.*)?\z`)
	stubString = regexp.MustCompile(`\A(?:"([^"\\]*)"|'([^']*)')\s*(?:#.*)?\z`)
)

// readStub reads the keys of a stub: one "key = value" to a line, then
// tables. It reads the values of tool and version only, as plain strings.
// Any other layout is not readable, and nothing is guessed from it.
func readStub(content []byte) stub {
	s := stub{readable: true}
	inTable := false
	scan := bufio.NewScanner(bytes.NewReader(content))
	for scan.Scan() {
		line := strings.TrimSpace(scan.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		if m := stubTable.FindStringSubmatch(line); m != nil {
			inTable = true
			name, _, _ := strings.Cut(m[1], ".")
			s.add(strings.TrimSpace(name))
			continue
		}
		m := stubKey.FindStringSubmatch(line)
		if m == nil {
			s.readable = false
			return s
		}
		if inTable {
			continue
		}
		switch m[1] {
		case "tool", "version":
			value := stubString.FindStringSubmatch(m[2])
			if value == nil {
				s.readable = false
				return s
			}
			if m[1] == "tool" {
				s.tool = value[1] + value[2]
			} else {
				s.version = value[1] + value[2]
			}
		default:
			s.add(m[1])
		}
	}
	if scan.Err() != nil {
		s.readable = false
	}
	return s
}

func (s *stub) add(key string) {
	switch key {
	case "url", "platforms":
		s.download = true
	case "bin":
		// Which program of the tool runs, not what is installed.
	case "":
		s.readable = false
	default:
		s.options = append(s.options, key)
	}
}

// gateToolStub gates `mise tool-stub FILE`. A stub runs like any program, so
// it is audited only when its tool is not installed yet.
func (r *run) gateToolStub(args []string) int {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return 0
	}
	file := args[0]
	dir, code := r.enter("to read the tool stub")
	if code != 0 {
		return code
	}
	if dir != "" && !filepath.IsAbs(file) {
		file = dir + "/" + file
	}
	content, err := os.ReadFile(file)
	if err != nil {
		// mise cannot read it either.
		return 0
	}
	s := readStub(content)
	if !s.readable {
		r.say("safe: mise tool-stub %s: safe cannot read which tool this file installs — not audit-gated; review manually", file)
		return 0
	}
	spec := s.tool
	if spec == "" {
		if s.download {
			// A file from a URL the stub names, checked against the
			// checksums beside it: a release binary, with no advisories.
			return 0
		}
		spec = filepath.Base(file)
	}
	if s.version != "" {
		spec += "@" + s.version
	}
	if r.isInstalled(spec) {
		return 0
	}
	return r.audit([]target{{spec: spec, options: strings.Join(s.options, ",")}})
}
