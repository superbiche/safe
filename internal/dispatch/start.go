package dispatch

import (
	"os"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/seam"
	"github.com/superbiche/safe/share"
)

const scannerName = "AUBE_SECURITY_SCANNER"

// row is one row of share/env.list.
type row struct{ name, holder, sentence string }

func rows() []row {
	var all []row
	for line := range strings.Lines(share.Env()) {
		field := strings.SplitN(strings.TrimSuffix(line, "\n"), "\t", 3)
		if len(field) == 3 && !strings.HasPrefix(field[0], "#") {
			all = append(all, row{field[0], field[1], field[2]})
		}
	}
	return all
}

func (r row) ignores(name string) bool {
	if r.holder != "ignored" {
		return false
	}
	prefix, ok := strings.CutSuffix(r.name, "*")
	return r.name == name || ok && strings.HasPrefix(name, prefix)
}

// Ignored lists, sorted, the variables the caller set that name something of
// safe's and change nothing.
func Ignored(h *host.Host) []string {
	list, taken := rows(), listedNames()
	passed, _ := seam.Value("env_passthrough")
	var names []string
	for _, name := range h.Caller.Names() {
		value := h.Caller.Get(name)
		if value == "" {
			continue
		}
		switch {
		case strings.HasPrefix(name, "SAFE_TEST_"):
		case strings.HasPrefix(name, "SAFE_"):
			if passed != "all" && !slices.Contains(taken, name) {
				names = append(names, name)
			}
		case name == scannerName:
			// The gate sets the adapter beside safe for every delegate, and a
			// gate started below that delegate inherits it.
			adapter := h.Dir + "/safe-scanner.mjs"
			if info, err := os.Stat(adapter); value != adapter || err != nil || !info.Mode().IsRegular() {
				names = append(names, name)
			}
		case slices.ContainsFunc(list, func(r row) bool { return r.ignores(name) }):
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// listedNames is what safe takes from its caller.
func listedNames() []string {
	var names []string
	for _, r := range rows() {
		if r.holder != "ignored" {
			names = append(names, r.name)
		}
	}
	return names
}

// SayIgnored prints one line about them, before the command says anything, so
// that the last line of a refusal stays the refusal.
func SayIgnored(h *host.Host) {
	names := Ignored(h)
	if len(names) == 0 {
		return
	}
	var how []string
	for _, r := range rows() {
		if !slices.ContainsFunc(names, r.ignores) {
			continue
		}
		for part := range strings.SplitSeq(r.sentence, "; ") {
			if !slices.Contains(how, part) {
				how = append(how, part)
			}
		}
	}
	how = append(how, "safe takes from the environment only the names safe doctor lists")
	h.Errorf("safe: ignoring %s from the environment (not read any more); %s", strings.Join(names, ", "), strings.Join(how, "; "))
}

// SayMissingTools names the plain tools this machine lacks, for the commands
// that report on it. A command that needs one refuses when it needs it.
func SayMissingTools(h *host.Host) {
	var missing []string
	for line := range strings.Lines(share.Tools()) {
		field := strings.Split(line, "\t")
		if len(field) < 7 || strings.HasPrefix(field[0], "#") || field[1] != "plain" {
			continue
		}
		if _, err := host.Tool(field[0]); err != nil {
			missing = append(missing, field[0]+" ("+host.Package(field[0])+")")
		}
	}
	if len(missing) > 0 {
		h.Errorf("safe: note — %d plain tool(s) missing from %s: %s; install them; details: safe doctor",
			len(missing), strings.ReplaceAll(host.SystemPath(), ":", " and "), strings.Join(missing, ", "))
	}
}

// fail prints one line and returns the status of a usage or a working error,
// which is not a refusal.
func fail(h *host.Host, format string, args ...any) int {
	h.Errorf("safe: "+format, args...)
	return 1
}

// printable replaces what would act on a terminal.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r >= 0x7f && r < 0xa0 {
			return '?'
		}
		return r
	}, s)
}

// shownPath is a path with every byte it has: as it is, or as a word of a shell
// when a byte of it would act on a terminal.
func shownPath(path string) string {
	if printable(path) == path {
		return path
	}
	return gate.ShellWord(path)
}

// readOwn reads a record safe wrote itself. A link in its place is not one.
func readOwn(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	return jsonfile.ReadRegular(path)
}
