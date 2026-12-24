package pkgaudit

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/audittool"
)

// Bounds of the requirement files safe follows.
const (
	maxRequirementFiles = 64
	maxRequirementDepth = 16
)

var (
	requirementComment = regexp.MustCompile(`(^|\s)#.*$`)
	longInclude        = regexp.MustCompile(`\A(--requirement|--constraint)[=\s]+(.+)\z`)
	shortInclude       = regexp.MustCompile(`\A-[rc]\s*(.+)\z`)
	requirementName    = regexp.MustCompile(`\A[A-Za-z0-9][A-Za-z0-9._-]*`)
)

// requirements reads requirement files and the files they include. gaps says
// what could not be read, and so could name anything.
func requirements(files []string) (names, gaps []string) {
	type include struct {
		path  string
		depth int
	}
	var queue []include
	for _, file := range files {
		queue = append(queue, include{file, 0})
	}
	gap := func(format string, args ...any) { gaps = append(gaps, audittool.Clean(fmt.Sprintf(format, args...))) }
	seen := map[string]bool{}
	for len(queue) > 0 {
		next := queue[0]
		queue = queue[1:]
		if next.depth > maxRequirementDepth {
			gap("include depth past %d at %s", maxRequirementDepth, next.path)
			continue
		}
		path, raw, err := readRequirements(next.path)
		if err != nil {
			gap("unreadable %s", next.path)
			continue
		}
		if seen[path] {
			continue
		}
		seen[path] = true
		if len(seen) > maxRequirementFiles {
			gap("more than %d requirement files", maxRequirementFiles)
			break
		}
		joined := ""
		for line := range strings.SplitSeq(raw, "\n") {
			line = strings.TrimSuffix(line, "\r")
			if rest, ok := strings.CutSuffix(line, `\`); ok {
				joined += rest + " "
				continue
			}
			line, joined = strings.TrimSpace(requirementComment.ReplaceAllString(joined+line, "")), ""
			target := ""
			if m := longInclude.FindStringSubmatch(line); m != nil {
				target = strings.TrimSpace(m[2])
			} else if m := shortInclude.FindStringSubmatch(line); m != nil {
				target = strings.TrimSpace(m[1])
			} else {
				// An option, a path or a URL names no package of an index.
				if name := requirementName.FindString(line); name != "" {
					names = append(names, name)
				}
				continue
			}
			if local, ok := strings.CutPrefix(target, "file://"); ok {
				target = local
			} else if strings.Contains(target, "://") {
				gap("remote include %s", sourceLabel(target))
				continue
			}
			if target == "" {
				gap("empty include in %s", path)
				continue
			}
			if !filepath.IsAbs(target) {
				target = filepath.Dir(path) + "/" + target
			}
			queue = append(queue, include{target, next.depth + 1})
		}
	}
	return names, gaps
}

// readRequirements reads one file under its real path, whole: the name of a
// file can end with a line break.
func readRequirements(file string) (path, text string, err error) {
	if path, err = filepath.Abs(file); err != nil {
		return "", "", err
	}
	if path, err = filepath.EvalSymlinks(path); err != nil {
		return "", "", err
	}
	if !isFile(path) {
		return "", "", errors.New("not a file")
	}
	raw, err := os.ReadFile(path)
	return path, string(raw), err
}

// PythonProject is the "private-python-project" command. The installer reads
// a requirements file with sources safe does not control, so a private name in
// one needs the operator.
func (a *Auditor) PythonProject(options map[string]string, files []string) int {
	view, err := a.privateView()
	if err != nil {
		return a.host.Refuse(exitInfrastructure, "safe audit: %v", err)
	}
	if view == nil || len(view.Registries("python")) == 0 {
		return exitGO
	}
	names, gaps := requirements(files)
	var private []string
	slices.Sort(names)
	for _, name := range slices.Compact(names) {
		if m := view.Match("python", name); isPrivate(m) && !slices.Contains(private, m.Name) {
			private = append(private, m.Name)
		}
	}
	var p *privateAnswer
	switch {
	case len(private) > 0:
		p = ask("private_route_unmodelled",
			"a requirements file names private-registry packages ("+strings.Join(private, ", ")+"); that route reads package sources safe does not control",
			"install them as explicit specs (pip install --index-url <origin>/simple <name>==<version>), or an operator may confirm at an interactive terminal").
			about(private[0], "requirements")
	case len(gaps) > 0:
		p = ask("private_route_unmodelled",
			"the requirement files could not be fully inventoried ("+strings.Join(gaps[:min(len(gaps), 3)], "; ")+
				"), so safe cannot show they name no private-registry package",
			"name the requirement files directly and keep their includes local, or an operator may confirm at an interactive terminal").
			about("requirements", "requirements")
	default:
		return exitGO
	}
	return a.finish("python", options["--gate"] == "install", false, *p)
}
