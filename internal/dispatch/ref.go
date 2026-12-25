package dispatch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/jsonfile"
)

const refUsage = `usage: safe ref add <https url> --for PROJECT --why TEXT [--at BRANCH|TAG|COMMIT] [--name NAME]
       safe ref list [--for PROJECT]
       safe ref remove PROJECT/NAME

Keeps the source of another project to read how it does something, for a named
question. add clones one commit without its history into
<references>/PROJECT/NAME, takes the write and execute permissions away, and
records the clone in <references>/PROJECT/MANIFEST.md. A symbolic link of the
source is a text file there: no link leads out of the clone. No credential of
yours is used, so the repository is a public one.

Nothing in a clone is to be built, run or obeyed, its agent files included.
Cite it as repo@commit:path:line.

<references> is ~/.local/share/safe/references, or the directory that
references.dir names in the run configuration.
`

// references are the clones of other people's code and the manifests that say
// what each is for.
type references struct {
	h        *host.Host
	ctx      context.Context
	dir      string
	protocol string // the only one git may speak
}

// Ref keeps the source of other projects for reading.
func Ref(h *host.Host, args []string) int {
	ctx, release := host.Stoppable()
	defer release()
	r := references{h, ctx, h.Roots.Data + "/references", "https"}
	if named, _ := section(readConfig(h), "references")["dir"].(string); named != "" {
		dir, ok := directory(h.Roots, named)
		if !ok {
			return fail(h, "references.dir in the run configuration is not an absolute path: %s", printable(named))
		}
		r.dir = dir
	}
	return r.run(args)
}

func (r references) run(args []string) int {
	verb := "help"
	if len(args) > 0 {
		verb, args = args[0], args[1:]
	}
	verbs := map[string]func(names []string, option map[string]string) error{"add": r.add, "list": r.list, "remove": r.remove}
	flags := map[string][]string{"add": {"--for", "--why", "--at", "--name"}, "list": {"--for"}}
	do := verbs[verb]
	if do == nil {
		if verb == "help" || verb == "--help" || verb == "-h" {
			fmt.Fprint(r.h.Stdout, refUsage)
			return 0
		}
		return fail(r.h, "unknown ref subcommand: %s (add, list, remove)", printable(verb))
	}
	option, names := map[string]string{}, []string{}
	for i := 0; i < len(args); i++ {
		name, value, joined := strings.Cut(args[i], "=")
		switch {
		case !strings.HasPrefix(name, "-"):
			names = append(names, args[i])
			continue
		case !slices.Contains(flags[verb], name):
			return fail(r.h, "unknown ref %s flag: %s", verb, printable(name))
		case !joined && i+1 < len(args):
			i++
			value = args[i]
		}
		if value == "" {
			return fail(r.h, "ref %s: %s requires a value", verb, name)
		}
		option[name] = value
	}
	err := do(names, option)
	if code := host.Stopped(r.ctx); code != 0 {
		return code
	}
	if err != nil {
		return fail(r.h, "ref %s: %v", verb, err)
	}
	return 0
}

// refName is a directory name that hides nothing and leads nowhere else.
var refName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)

func (r references) manifest(project string) string { return r.dir + "/" + project + "/MANIFEST.md" }

func (r references) add(names []string, option map[string]string) error {
	project, why, at := option["--for"], option["--why"], option["--at"]
	if len(names) != 1 || project == "" || why == "" {
		return errors.New("needs one URL, --for PROJECT and --why TEXT (the question it answers)")
	}
	from, err := url.Parse(names[0])
	switch {
	case err != nil || from.Scheme != r.protocol || printable(names[0]) != names[0]:
		return fmt.Errorf("the URL must be an %s one", r.protocol)
	case from.User != nil || from.RawQuery != "" || from.Fragment != "":
		// The manifest keeps the URL, and git would send what it names.
		return errors.New("the URL must hold no user, password or query")
	case strings.HasPrefix(at, "-") || printable(at) != at || strings.Contains(at, ":"):
		return fmt.Errorf("--at names no branch, tag or commit: %s", printable(at))
	}
	upstream := strings.TrimRight(names[0], "/")
	name := option["--name"]
	if name == "" {
		name = strings.TrimSuffix(path.Base(from.Path), ".git")
	}
	if !refName.MatchString(project) || !refName.MatchString(name) {
		return fmt.Errorf("%s/%s is not a place for a clone: use letters, digits, '.', '_' and '-'", printable(project), printable(name))
	}
	home := r.dir + "/" + project + "/" + name
	if row := r.row(project, name); row != nil && realDir(home) {
		if row[1] != upstream || at != "" {
			return fmt.Errorf("%s/%s is there already (%s at %s): remove it first, or choose another --name", project, name, row[1], row[2])
		}
		fmt.Fprintf(r.h.Stdout, "safe ref: %s/%s is there already, at %s\n%s\n", project, name, row[2], home)
		return nil
	}
	if _, err := os.Lstat(home); err == nil {
		return fmt.Errorf("%s exists and the manifest does not know it", home)
	}

	if err := os.MkdirAll(filepath.Dir(home), 0o755); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(filepath.Dir(home), ".clone-")
	if err != nil {
		return err
	}
	defer removeReadOnly(stage)
	if at == "" {
		at = "HEAD"
	}
	commit, err := r.clone(stage, upstream, at)
	if err != nil {
		return err
	}
	licence := licenceOf(stage)
	if err := readOnly(stage); err != nil {
		return err
	}
	// The line comes first: a clone the manifest does not know cannot be left.
	row := []string{name, upstream, commit, licence, fmt.Sprintf("%s (first use %s)", why, time.Now().Format(time.DateOnly))}
	if err := r.edit(project, name, row); err != nil {
		return err
	}
	if err := os.Rename(stage, home); err != nil {
		return errors.Join(err, r.edit(project, name, nil))
	}
	fmt.Fprintf(r.h.Stdout, "safe ref: %s/%s at %s, licence: %s\n%s\n", project, name, commit, licence, home)
	return nil
}

// clone puts one commit of upstream in dir, and names it with its date.
func (r references) clone(dir, upstream, at string) (string, error) {
	if _, err := host.Tool("git"); err != nil {
		return "", errors.New(host.Remedy("git"))
	}
	for _, args := range [][]string{
		{"init", "--quiet", "--template="},
		{"config", "core.symlinks", "false"},
		{"config", "core.fileMode", "false"},
		{"remote", "add", "origin", upstream},
		{"fetch", "--quiet", "--depth=1", "--no-tags", "--no-recurse-submodules", "origin", at},
		{"-c", "advice.detachedHead=false", "checkout", "--quiet", "--detach", "FETCH_HEAD"},
	} {
		cmd := r.git(dir, args...)
		var said bytes.Buffer
		cmd.Stderr = &said
		if err := cmd.Run(); err != nil {
			why := lastLine(said.Bytes(), "fatal: ")
			switch {
			case strings.HasPrefix(why, "could not read Username"):
				why = "no public repository is at " + upstream
			case why == "":
				why = err.Error() + " " + printable(strings.TrimSpace(said.String()))
			}
			return "", fmt.Errorf("git cannot fetch %s: %s", at, why)
		}
	}
	raw, err := r.git(dir, "log", "-1", "--format=%h (%cs)", "--abbrev=12").Output()
	return strings.TrimSpace(string(raw)), err
}

// git runs in a clone with no configuration, no credential and one protocol. A
// server that sends nothing for a minute is given up.
func (r references) git(dir string, args ...string) *exec.Cmd {
	cmd := r.h.Command(r.ctx, "git", append([]string{"-C", dir, "-c", "http.lowSpeedLimit=1", "-c", "http.lowSpeedTime=60"}, args...)...)
	cmd.Env = append(cmd.Env, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0",
		"GIT_ALLOW_PROTOCOL="+r.protocol, "GIT_CEILING_DIRECTORIES="+filepath.Dir(dir))
	return cmd
}

func (r references) list(names []string, option map[string]string) error {
	if len(names) > 0 {
		return errors.New("takes no name: use --for PROJECT")
	}
	manifests, _ := filepath.Glob(r.manifest("*"))
	for _, file := range manifests {
		project := filepath.Base(filepath.Dir(file))
		if only := option["--for"]; only != "" && only != project {
			continue
		}
		_, rows, err := readManifest(file)
		if err != nil {
			return err
		}
		for _, row := range rows {
			note := ""
			if !realDir(filepath.Dir(file) + "/" + row[0]) {
				note = "  [missing]"
			}
			fmt.Fprintf(r.h.Stdout, "%s/%s  %s  %s%s\n    %s\n    %s\n", project, row[0], row[2], row[3], note, row[1], row[4])
		}
	}
	return nil
}

func (r references) remove(names []string, _ map[string]string) error {
	if len(names) != 1 {
		return errors.New("needs one PROJECT/NAME")
	}
	project, name, _ := strings.Cut(names[0], "/")
	if !refName.MatchString(project) || !refName.MatchString(name) || r.row(project, name) == nil {
		return fmt.Errorf("no manifest names %s (safe ref list)", printable(names[0]))
	}
	if err := removeReadOnly(r.dir + "/" + project + "/" + name); err != nil {
		return err
	}
	if err := r.edit(project, name, nil); err != nil {
		return err
	}
	fmt.Fprintf(r.h.Stdout, "safe ref: removed %s/%s\n", project, name)
	return nil
}

// The manifest is a page people read and complete. safe owns the lines of its
// table, one for each clone, and leaves the rest as it is.
const manifestTable = "| Dir | Upstream | Commit (date) | Licence | Good for |\n|---|---|---|---|---|\n"

// readManifest returns the lines of a manifest and the rows of its table, each
// by the number of its line. A manifest that is not there is an empty one.
func readManifest(file string) (lines []string, rows map[int][]string, err error) {
	raw, err := jsonfile.ReadRegular(file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	rows = map[int][]string{}
	table := false
	for line := range strings.Lines(string(raw)) {
		lines = append(lines, line)
		cells := tableCells(line)
		switch {
		case len(cells) < 5:
			table = false
		case cells[0] == "Dir":
			table = true
		case table && strings.Trim(cells[0], "-: ") != "":
			rows[len(lines)-1] = cells
		}
	}
	return lines, rows, nil
}

func tableCells(line string) (cells []string) {
	line, ok := strings.CutPrefix(strings.TrimSpace(line), "|")
	if !ok {
		return nil
	}
	for cell := range strings.SplitSeq(strings.ReplaceAll(strings.TrimSuffix(line, "|"), `\|`, "\x00"), "|") {
		cells = append(cells, printable(strings.ReplaceAll(strings.TrimSpace(cell), "\x00", "|")))
	}
	return cells
}

// row is the line of a clone in the manifest, nil without one.
func (r references) row(project, name string) []string {
	_, rows, _ := readManifest(r.manifest(project))
	for _, row := range rows {
		if row[0] == name {
			return row
		}
	}
	return nil
}

// edit replaces the line of a clone. No row removes it.
func (r references) edit(project, name string, row []string) error {
	file := r.manifest(project)
	return jsonfile.WithRegularLock(file, func() error {
		lines, rows, err := readManifest(file)
		if err != nil {
			return err
		}
		if lines == nil {
			lines = slices.Collect(strings.Lines("# Reference code for " + project + "\n\nKept by `safe ref`, to read only: never built, never run. Cite `repo@commit:path:line`.\n\n" + manifestTable))
		}
		end := slices.IndexFunc(lines, func(line string) bool { cells := tableCells(line); return len(cells) >= 5 && cells[0] == "Dir" })
		if end < 0 {
			lines = append(lines, "\n")
			end = len(lines)
			lines = append(lines, slices.Collect(strings.Lines(manifestTable))...)
		}
		for end < len(lines) && tableCells(lines[end]) != nil {
			end++
		}
		if row != nil {
			text := "|"
			for _, cell := range row {
				text += " " + strings.ReplaceAll(printable(cell), "|", `\|`) + " |"
			}
			if last := lines[end-1]; !strings.HasSuffix(last, "\n") {
				lines[end-1] = last + "\n"
			}
			lines = slices.Insert(lines, end, text+"\n")
		}
		for at, known := range rows {
			if known[0] == name {
				lines[at] = ""
			}
		}
		return replaceText(file, strings.Join(lines, ""))
	})
}

func replaceText(file, text string) error {
	next, err := os.CreateTemp(filepath.Dir(file), ".manifest-")
	if err != nil {
		return err
	}
	defer os.Remove(next.Name())
	_, err = next.WriteString(text)
	if err := errors.Join(err, next.Chmod(0o644), next.Close()); err != nil {
		return err
	}
	return os.Rename(next.Name(), file)
}

func realDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir()
}

// readOnly takes the write and execute permissions of a tree away.
func readOnly(dir string) error {
	return filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case entry.IsDir():
			return os.Chmod(path, 0o555)
		case entry.Type().IsRegular():
			return os.Chmod(path, 0o444)
		}
		return fmt.Errorf("%s is neither a file nor a directory", path)
	})
}

// removeReadOnly deletes a tree whose directories let nobody write.
func removeReadOnly(dir string) error {
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && entry.IsDir() {
			err = os.Chmod(path, 0o755)
		}
		return err
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return os.RemoveAll(dir)
}

// licences are sentences that tell a licence from the others, the longer
// names first: the GPL is named in the text of the AGPL and the LGPL.
var licences = []struct{ text, name string }{
	{"GNU AFFERO GENERAL PUBLIC LICENSE", "AGPL (reference only)"},
	{"GNU LESSER GENERAL PUBLIC LICENSE", "LGPL (reference only)"},
	{"GNU GENERAL PUBLIC LICENSE", "GPL (reference only)"},
	{"Mozilla Public License", "MPL"},
	{"Apache License", "Apache"},
	{"Permission is hereby granted, free of charge", "MIT"},
	{"Permission to use, copy, modify, and/or distribute", "ISC"},
	{"Redistribution and use in source and binary forms", "BSD-2-Clause"},
	{"This is free and unencumbered software", "Unlicense"},
}

var licenceVersion = regexp.MustCompile(`(?i)\bversion (\d(?:\.\d)?)`)

// licenceOf reads the licence of a source from the file that holds it. It is a
// note for the reader, who checks it before they copy code.
func licenceOf(dir string) string {
	entries, _ := os.ReadDir(dir)
	for _, entry := range entries {
		upper := strings.ToUpper(entry.Name())
		if !entry.Type().IsRegular() || !slices.ContainsFunc([]string{"LICENSE", "LICENCE", "COPYING", "UNLICENSE"}, func(start string) bool { return strings.HasPrefix(upper, start) }) {
			continue
		}
		raw, _ := os.ReadFile(dir + "/" + entry.Name())
		text := strings.Join(strings.Fields(string(raw)), " ")
		// The title of a licence is at its start; its body names others.
		first, found := len(text), ""
		for _, licence := range licences {
			if at := strings.Index(text, licence.text); at >= 0 && at < first && (found == "" || at < 400) {
				first, found = at, licence.name
			}
		}
		switch {
		case found == "":
			return "unknown, read " + printable(entry.Name())
		case found == "BSD-2-Clause" && strings.Contains(text, "Neither the name of"):
			return "BSD-3-Clause"
		}
		if number := licenceVersion.FindStringSubmatch(text[first:min(len(text), first+200)]); number != nil {
			name, note, _ := strings.Cut(found, " ")
			found = strings.TrimSpace(name + "-" + number[1] + " " + note)
		}
		return found
	}
	return "none found"
}
