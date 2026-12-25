// Package setup installs safe and removes it.
//
// An installation is one directory of programs with one binary in it, links to
// that binary under the names of its programs, the record of the roots, and
// the small shell wrappers that stand in front of the package managers. The
// binary that runs here is the one that gets installed: install.sh builds it
// and starts it.
//
// What can fail or take time comes first. The files of the new installation
// are written beside those they replace, and the renames then follow each
// other, so that a failure leaves the installation that was there.
package setup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/share"
)

// session is one run of the installer or of the uninstaller.
type session struct {
	h      *host.Host
	ctx    context.Context
	opt    options
	passwd string // the home the system gives this user
	roots  roots.Roots
	left   []string // what an uninstall could not remove
}

// failure ends a run with one line and a status.
type failure struct {
	code int
	text string
}

func (f *failure) Error() string { return f.text }

func fail(format string, args ...any) error { return &failure{1, fmt.Sprintf(format, args...)} }

func refuse(format string, args ...any) error {
	return &failure{host.Policy, "refused: " + fmt.Sprintf(format, args...)}
}

// Install is the installer.
func Install(version string, args []string) int {
	return run("install", version, args, installUsage, (*session).install)
}

// Uninstall removes an installation.
func Uninstall(version string, args []string) int {
	return run("uninstall", version, args, uninstallUsage, (*session).uninstall)
}

func run(name, version string, args []string, usage string, do func(*session) error) int {
	defer removeBuild()
	h, code := host.StartInstaller(name, version)
	if h == nil {
		return code
	}
	// Files other programs read, whatever the caller's shell says.
	syscall.Umask(0o022)
	ctx, release := host.Stoppable()
	defer release()
	s := &session{h: h, ctx: ctx}
	opt, err := readOptions(args, name == "install")
	switch {
	case errors.Is(err, errUsage):
		io.WriteString(h.Stderr, usage)
		return 2
	case err == nil && opt.help:
		io.WriteString(h.Stdout, usage)
		return 0
	case err == nil:
		s.opt = opt
		err = do(s)
	}
	if code := host.Stopped(ctx); code != 0 {
		return code
	}
	if err == nil {
		return 0
	}
	s.say("31", "%v", err)
	if f, ok := errors.AsType[*failure](err); ok {
		return f.code
	}
	return 1
}

// removeBuild removes the directory install.sh built this program in.
func removeBuild() {
	if exe, err := os.Executable(); err == nil && strings.HasPrefix(filepath.Base(filepath.Dir(exe)), "safe-build.") {
		os.RemoveAll(filepath.Dir(exe))
	}
}

func (s *session) info(format string, args ...any) { s.say("36", format, args...) }

func (s *session) warn(format string, args ...any) { s.say("33", format, args...) }

func (s *session) say(color, format string, args ...any) {
	prefix := s.h.Name + ":"
	if host.IsTerminal(s.h.Stderr) {
		prefix = "\x1b[" + color + "m" + prefix + "\x1b[0m"
	}
	s.h.Errorf("%s %s", prefix, printable(fmt.Sprintf(format, args...)))
}

// printable keeps the bytes of a path from acting on the terminal.
func printable(text string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r >= 0x7f && r < 0xa0 {
			return '?'
		}
		return r
	}, text)
}

// checkTools refuses a machine without a tool an installation does not work
// without, before anything changes. features is what is missing for one
// feature only.
func checkTools() (features string, err error) {
	missing := ""
	for _, tool := range share.Tools() {
		if tool.Class != "plain" {
			continue
		}
		if _, err := host.Tool(tool.Name); err == nil {
			continue
		}
		text := " " + tool.Name + " (" + host.Package(tool.Name) + ") for " + tool.Feature + ";"
		if tool.When == "start" {
			missing += text
		} else {
			features += text
		}
	}
	if missing != "" {
		return "", fail("missing system tools (safe looks for them only in %s):%s install the packages, then rerun; nothing was installed", systemDirs(), missing)
	}
	return features, nil
}

func systemDirs() string { return strings.ReplaceAll(host.SystemPath(), ":", " and ") }

func isFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}

func isLink(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode()&os.ModeSymlink != 0
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}
