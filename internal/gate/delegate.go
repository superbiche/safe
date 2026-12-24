package gate

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/runprobe"
)

// Delegate is the real program behind a gated name.
type Delegate struct {
	Path string
	// Argv0 is the tool's name when Path is the version manager standing for
	// it, which reads there what to run. Empty otherwise.
	Argv0 string
}

// Refusal stops a command before anything started.
type Refusal struct {
	Code int
	// Reason is the cause alone, for a caller that has its own sentence.
	Reason string
	// Unread is the file that could not be told from safe's own wrapper.
	Unread string
	line   string
}

// Line is the last stderr line. label is what is refused: "npm dedupe".
func (r *Refusal) Line(label string) string {
	if r.Code != host.Policy {
		return r.line
	}
	return "safe: BLOCKED " + label + " — " + r.line + "; details: safe explain"
}

var errNotFound = errors.New("not on PATH")

// unreadable is a candidate that could be safe's own wrapper or the real tool.
// It is never used and never passed over for the next one.
type unreadable struct {
	path      string
	displaced bool
}

func (u *unreadable) Error() string { return u.path + " could not be read" }

func (u *unreadable) refusal(tool string) *Refusal {
	reason := ShellWord(u.path) + " could not be read, so safe cannot tell its own wrapper from the real " + tool
	remedy := "make it readable or take its directory out of PATH"
	if u.displaced {
		// Its directory is the one safe's wrappers are in: without it on PATH
		// the tool would run ungated.
		reason += ", which was moved aside there when safe was installed"
		remedy = "make it readable"
	}
	return &Refusal{Code: host.Policy, Reason: reason, Unread: u.path,
		line: reason + "; nothing was started; run the command again, and if that file still cannot be read, " + remedy}
}

const relativeManager = "a version manager found through a relative PATH entry (mise)"

// lookup finds the first executable of that name on the caller's PATH that is
// not a wrapper of safe. A shim of the version manager is one: managed is true.
//
// every reads each PATH entry as a shell does. Otherwise an empty PATH and an
// empty last entry are not the current directory.
func (g *Gate) lookup(tool string, every bool) (path string, managed bool, err error) {
	dirs := strings.Split(g.Host.Caller.Get("PATH"), ":")
	if last := len(dirs) - 1; !every && dirs[last] == "" {
		dirs = dirs[:last]
	}
	displaced := ""
	var unread *unreadable
	for _, dir := range dirs {
		if dir == "" {
			dir = "."
		}
		candidate := strings.TrimSuffix(dir, "/") + "/" + tool
		if !g.executable(candidate) {
			continue
		}
		wrapped, marker, err := g.wrapper(candidate)
		if err != nil {
			return "", false, &unreadable{path: candidate}
		}
		if !wrapped {
			return candidate, false, nil
		}
		if tool != "mise" && marker == "mise" {
			return candidate, true, nil
		}
		// The only installation of a tool can sit where its wrapper goes: the
		// installer moves it to <tool>.original. A tool further along PATH
		// still wins, so that the version of a project is never overridden.
		if original := candidate + ".original"; displaced == "" && unread == nil && g.executable(original) {
			switch wrapped, _, err := g.wrapper(original); {
			case err != nil:
				unread = &unreadable{path: original, displaced: true}
			case !wrapped:
				displaced = original
			}
		}
	}
	if unread != nil {
		return "", false, unread
	}
	if displaced == "" {
		return "", false, errNotFound
	}
	return displaced, false, nil
}

// Lookup finds the first program of that name on the caller's PATH that is not
// a wrapper of safe, spelled as PATH spells it. managed: it is a shim of the
// version manager, which leads back to the gate.
func (g *Gate) Lookup(tool string) (path string, managed bool, err error) {
	return g.lookup(g.asTyped(tool), false)
}

func (g *Gate) executable(path string) bool { return host.Executable(g.Path(path)) }

// Executable reports whether the command could start that file.
func (g *Gate) Executable(path string) bool { return g.executable(path) }

// Wrapped reports whether a file is one of safe's wrappers. One that cannot be
// read is not known to be.
func (g *Gate) Wrapped(path string) bool {
	if !g.executable(path) {
		return false
	}
	wrapped, _, err := g.wrapper(path)
	return err == nil && wrapped
}

var readHeader = runprobe.WrapperHeader

// wrapper reads the marker of the generated wrappers. marker is the tool the
// second line names.
func (g *Gate) wrapper(path string) (wrapped bool, marker string, err error) {
	lines, err := readHeader(g.Path(path))
	if err != nil {
		return false, "", err
	}
	for _, line := range lines {
		wrapped = wrapped || bytes.Contains(line, []byte("# safe-gate-wrapper"))
	}
	if len(lines) == 2 && bytes.HasPrefix(lines[1], []byte("# safe-gate-wrapper ")) {
		if at := bytes.LastIndex(lines[1], []byte(" tool=")); at >= 0 {
			marker = string(lines[1][at+len(" tool="):])
		}
	}
	return wrapped, marker, nil
}

// FindManager finds the real mise behind its shims. An entry of PATH that is
// not absolute would make the gate start a file of the project as the manager:
// that is refused, never passed over. found is false when there is no mise.
func (g *Gate) FindManager() (path string, found bool, refusal *Refusal) {
	path, _, err := g.lookup("mise", true)
	var unread *unreadable
	switch {
	case errors.As(err, &unread):
		return "", false, unread.refusal("mise")
	case err != nil:
		return "", false, nil
	case !filepath.IsAbs(path):
		return "", false, &Refusal{Code: host.Policy, Reason: relativeManager,
			line: relativeManager + ": the command's delegate is the manager's shim, and an empty or relative PATH entry before the manager's directory resolves in the current directory; put the manager's directory on PATH as an absolute entry before any empty or relative one"}
	}
	return path, true, nil
}

// FindDelegate finds what a command that is let through runs. A mise shim
// leads back to the gate, so the manager is started in its place, under the
// tool's name.
func (g *Gate) FindDelegate(tool string) (Delegate, *Refusal) {
	tool = g.asTyped(tool)
	path, managed, err := g.lookup(tool, false)
	var unread *unreadable
	if errors.As(err, &unread) {
		return Delegate{}, unread.refusal(tool)
	}
	if err != nil {
		return Delegate{}, &Refusal{Code: 127, line: "safe: gate: " + tool + ": command not found (no non-wrapper " + tool + " on PATH)"}
	}
	if !managed {
		return Delegate{Path: path}, nil
	}
	manager, found, refusal := g.FindManager()
	if refusal != nil {
		return Delegate{}, refusal
	}
	if !found {
		return Delegate{}, &Refusal{Code: 127, line: "safe: gate: " + tool + ": command not found (its delegate is a mise shim and no non-wrapper mise is on PATH)"}
	}
	return Delegate{Path: manager, Argv0: tool}, nil
}

// Exec ends the command: it replaces this process with the real tool, in the
// caller's environment and with the caller's words. It returns when the tool
// could not start, at once in an audit-only pass, and after the tool with Wait.
func (g *Gate) Exec(tool string, args ...string) int {
	if g.AuditOnly {
		return 0
	}
	d, refusal := g.FindDelegate(tool)
	if refusal != nil {
		return g.refuse(refusal.Code, "%s", refusal.Line(tool))
	}
	if g.Wait {
		cmd, finish := g.DelegateCommand(context.Background(), d, args...)
		defer finish()
		cmd.Stdin, cmd.Stdout, cmd.Stderr = g.Host.Stdin, g.Host.Stdout, g.Host.Stderr
		return host.ExitCode(cmd.Run())
	}
	g.offerScanner()
	if d.Argv0 == "" {
		return g.Host.ExecDelegate(d.Path, args...)
	}
	path, file, err := managerPath(d.Path)
	if err != nil {
		return g.refuse(126, "safe gate: cannot launch %s through mise, check /proc/self/fd and read access to %s", tool, ShellWord(d.Path))
	}
	if file != nil {
		if err := keepOnExec(file); err != nil {
			return g.refuse(126, "safe gate: cannot launch %s through mise: %v", tool, err)
		}
	}
	return g.Host.ExecDelegateAs(d.Argv0, path, args...)
}

// DelegateCommand prepares a question to the delegate in the environment and
// the directory the command will have. finish closes what the command needs
// open, after it ended.
func (g *Gate) DelegateCommand(ctx context.Context, d Delegate, args ...string) (cmd *exec.Cmd, finish func()) {
	g.offerScanner()
	cmd = g.Host.AsCaller(ctx, d.Path, args...)
	cmd.Dir = g.Dir
	if d.Argv0 == "" || cmd.Err != nil {
		return cmd, func() {}
	}
	cmd.Args[0] = d.Argv0
	path, file, err := managerPath(d.Path)
	if err != nil {
		cmd.Err = err
		return cmd, func() {}
	}
	if file == nil {
		cmd.Path = path
		return cmd, func() {}
	}
	// The first extra file is descriptor 3 of the child.
	cmd.ExtraFiles = []*os.File{file}
	cmd.Path = "/proc/self/fd/3"
	return cmd, func() { file.Close() }
}

// offerScanner points a host that has a scanner interface (mise's embedded
// installer) at safe's adapter, whatever scanner the caller named: an install
// that a child of the delegate runs is gated too.
func (g *Gate) offerScanner() {
	adapter := g.Host.Dir + "/safe-scanner.mjs"
	if info, err := os.Stat(adapter); err == nil && info.Mode().IsRegular() {
		g.Host.Caller.Override("AUBE_SECURITY_SCANNER", adapter)
	}
}

// ShellWord is a path as one word of a shell, so that no byte of it acts on
// the terminal that shows it.
func ShellWord(word string) string {
	if word == "" {
		return "''"
	}
	plain, printable := true, true
	for i := 0; i < len(word); i++ {
		b := word[i]
		plain = plain && (b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || strings.IndexByte("%+-./:=@_", b) >= 0)
		printable = printable && b >= ' ' && b < 0x7f
	}
	if plain {
		return word
	}
	var out strings.Builder
	if printable {
		for i := 0; i < len(word); i++ {
			if strings.IndexByte(" !\"#$&'()*;<>?[\\]^`{|},~", word[i]) >= 0 {
				out.WriteByte('\\')
			}
			out.WriteByte(word[i])
		}
		return out.String()
	}
	out.WriteString("$'")
	for i := 0; i < len(word); i++ {
		switch b := word[i]; {
		case b == '\n':
			out.WriteString(`\n`)
		case b == '\t':
			out.WriteString(`\t`)
		case b == '\r':
			out.WriteString(`\r`)
		case b < ' ' || b >= 0x7f:
			out.WriteString("\\" + string([]byte{'0' + b>>6, '0' + b>>3&7, '0' + b&7}))
		case b == '\'' || b == '\\':
			out.WriteByte('\\')
			out.WriteByte(b)
		default:
			out.WriteByte(b)
		}
	}
	out.WriteString("'")
	return out.String()
}
