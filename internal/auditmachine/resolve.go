package auditmachine

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Tool is one row of the installed tools.list, in declaration order.
type Tool struct {
	Name    string  `json:"name"`
	Class   string  `json:"class"`
	Path    *string `json:"path"`
	Present bool    `json:"present"`
	Package string  `json:"package"`
	Debian  string  `json:"package_debian"`
	When    string  `json:"when"`
	Feature string  `json:"needed_by"`
}

type Resolver struct {
	Tools          []Tool
	System, Caller string
	Dirs           []string
	Cached         Entry
}

func NewResolver(list, system, caller string, dirs []string) (Resolver, error) {
	r := Resolver{System: system, Caller: caller, Dirs: dirs}
	data, err := readRegular(list, 0)
	if err != nil {
		return r, err
	}
	r.Tools, err = ParseTools(string(data))
	return r, err
}

// ParseTools reads the text of tools.list.
func ParseTools(list string) ([]Tool, error) {
	var tools []Tool
	seen := map[string]bool{}
	for _, line := range strings.Split(list, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 7 || f[0] == "" || strings.ContainsAny(f[0], "/\x00") || seen[f[0]] {
			return nil, os.ErrInvalid
		}
		seen[f[0]] = true
		switch f[1] {
		case "plain", "project", "delegate", "probed":
		default:
			return nil, os.ErrInvalid
		}
		tools = append(tools, Tool{Name: f[0], Class: f[1], Package: f[2], Debian: f[3], When: f[4], Feature: f[5]})
	}
	if len(tools) == 0 {
		return nil, os.ErrInvalid
	}
	return tools, nil
}

// Preserve the spelling of each directory. Cleaning ".." before following
// a symlink can select a different program. Only the caller search admits
// relative components, including the empty component for the working directory.
func findTool(name string, dirs []string, caller bool) string {
	if name == "" || strings.ContainsRune(name, '/') {
		return ""
	}
	for _, d := range dirs {
		if !caller && !filepath.IsAbs(d) {
			continue
		}
		if d == "" {
			d = "."
		}
		path := strings.TrimSuffix(d, "/") + "/" + name
		if executable(path) {
			return path
		}
	}
	return ""
}

func (r Resolver) Class(name string) string {
	for _, t := range r.Tools {
		if t.Name == name {
			return t.Class
		}
	}
	return "plain"
}

// ManagementMise is the operator's tool for listing installations. Unlike
// the delegated mise command, it never searches the caller's PATH.
func (r Resolver) ManagementMise() string {
	if p := findTool("mise", r.Dirs, false); p != "" {
		return p
	}
	return findTool("mise", strings.Split(r.System, ":"), false)
}

func (r Resolver) Resolve(name string) string {
	switch r.Class(name) {
	case "delegate", "project":
		return findTool(name, strings.Split(r.Caller, ":"), true)
	case "probed":
		if p := r.Cached.Path(name); filepath.IsAbs(p) && executable(p) {
			return p
		}
		return findTool(name, r.Dirs, false)
	default:
		return findTool(name, strings.Split(r.System, ":"), false)
	}
}

// Where a toolchain is that its own installer put on the machine for everyone.
var toolchains = []string{"/usr/local/bin", "/usr/local/go/bin"}

// ScannerDirs is the PATH a scanner starts its own programs from: the go of
// govulncheck, the node of a scanner written for it. The caller's PATH is not
// in it: a program a project puts first there would answer for the check.
func (r Resolver) ScannerDirs() []string {
	return slices.Concat(r.Dirs, strings.Split(r.System, ":"), toolchains)
}

// Unfound names the programs a scanner of this machine starts by name and does
// not find, though the caller's PATH has them.
func (r Resolver) Unfound() []string {
	var names []string
	for _, t := range r.Tools {
		if t.Class != "probed" {
			continue
		}
		if path := r.Resolve(t.Name); path != "" {
			name := needs(t.Name, path)
			if !slices.Contains(names, name) && findTool(name, r.ScannerDirs(), false) == "" && findTool(name, strings.Split(r.Caller, ":"), true) != "" {
				names = append(names, name)
			}
		}
	}
	return names
}

// needs names the program a scanner starts by name, when that can be told
// from its file.
func needs(name, path string) string {
	if name == "govulncheck" {
		return "go"
	}
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	line, _ := bufio.NewReader(io.LimitReader(file, 256)).ReadString('\n')
	words := strings.Fields(strings.TrimPrefix(line, "#!"))
	if !strings.HasPrefix(line, "#!") || len(words) < 2 || filepath.Base(words[0]) != "env" {
		return ""
	}
	if words[1] == "-S" && len(words) > 2 {
		return words[2]
	}
	return words[1]
}

// Detection includes distribution tools. Normal resolution of a probed
// name only uses those paths once they have been recorded in the cache.
func (r Resolver) Detect() Entry {
	dirs := append(strings.Split(r.System, ":"), r.Dirs...)
	e := make(Entry)
	for _, name := range probeTools {
		p := findTool(name, dirs, false)
		if p == "" {
			e[name] = nil
		} else {
			e[name] = &p
		}
	}
	return e
}

type Delegate struct{ Name, Status, Path string }
type Report struct {
	System       string   `json:"system_path"`
	Tools        []Tool   `json:"tools"`
	Delegates    []string `json:"looked_up_on_caller_path"`
	Unrecorded   []string `json:"unrecorded_on_caller_path"`
	Relative     []string `json:"manager_on_relative_path"`
	Unclassified []string `json:"unclassified_on_caller_path"`
}

// Wrapper and version-manager classification belongs to private_real_tool.
// Consume exactly one answer per caller-owned row, in the same list order.
func (r Resolver) Report(answers []Delegate) (Report, error) {
	doc := Report{System: r.System, Tools: []Tool{}, Delegates: []string{}, Unrecorded: []string{}, Relative: []string{}, Unclassified: []string{}}
	for _, t := range r.Tools {
		var p string
		switch t.Class {
		case "delegate", "project":
			if len(answers) == 0 || answers[0].Name != t.Name {
				return Report{}, os.ErrInvalid
			}
			a := answers[0]
			answers = answers[1:]
			doc.Delegates = append(doc.Delegates, t.Name)
			switch a.Status {
			case "0":
				if a.Path == "" {
					return Report{}, os.ErrInvalid
				}
				p = a.Path
			case "1":
			case "3":
				doc.Relative = append(doc.Relative, t.Name)
			case "4":
				doc.Unclassified = append(doc.Unclassified, t.Name)
			default:
				return Report{}, os.ErrInvalid
			}
		default:
			p = r.Resolve(t.Name)
			if p == "" && t.Class == "probed" && findTool(t.Name, strings.Split(r.Caller, ":"), true) != "" {
				doc.Unrecorded = append(doc.Unrecorded, t.Name)
			}
		}
		if p != "" {
			t.Present = true
			t.Path = &p
		}
		doc.Tools = append(doc.Tools, t)
	}
	if len(answers) != 0 {
		return Report{}, os.ErrInvalid
	}
	return doc, nil
}

func (doc Report) Render(w io.Writer, relative, hint, unclassified string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "tools (plain tools are looked up only in %s):\n", doc.System)
	for _, t := range doc.Tools {
		desc := "MISSING (package: " + t.Package
		if t.Package != t.Debian {
			desc += ", Debian: " + t.Debian
		}
		desc += ")"
		switch {
		case t.Present:
			desc = *t.Path
		case slices.Contains(doc.Relative, t.Name):
			desc = "NOT LOOKED UP (" + relative + ")"
		case slices.Contains(doc.Unclassified, t.Name):
			desc = "NOT CLASSIFIED (" + unclassified + ")"
		}
		fmt.Fprintf(&b, "  %-18.18s%-9.9s%s\n", t.Name, t.Class, desc)
	}
	fmt.Fprintf(&b, "looked up on the caller's PATH: %s\n", strings.Join(doc.Delegates, " "))
	if len(doc.Relative) > 0 {
		fmt.Fprintf(&b, "behind a shim and not looked up (%s; %s): %s\n", relative, hint, strings.Join(doc.Relative, " "))
	}
	if len(doc.Unclassified) > 0 {
		fmt.Fprintf(&b, "not classified (%s): %s\n", unclassified, strings.Join(doc.Unclassified, " "))
	}
	if len(doc.Unrecorded) > 0 {
		fmt.Fprintf(&b, "on the caller's PATH and NOT found by a scan (not in the tool cache or the probe directories): %s\n", strings.Join(doc.Unrecorded, " "))
		b.WriteString("  record them: install them where `safe audit setup` looks (the probe directories) and run `safe audit setup`\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// Requirements follows project and ecosystem order, collapsing repeats.
func Requirements(scanners []string) []string {
	var names []string
	seen := map[string]bool{}
	for _, name := range scanners {
		switch name {
		case "npm-audit":
			name = "npm"
		case "composer-audit":
			name = "composer"
		}
		if name != "" && !seen[name] {
			names = append(names, name)
			seen[name] = true
		}
	}
	return names
}
