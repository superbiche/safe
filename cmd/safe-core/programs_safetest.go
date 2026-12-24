//go:build safetest

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/superbiche/safe/internal/host"
)

// portFor starts the port of a program for the commands it covers. The others
// go to the Bash program, which a layout made with SAFE_TEST_PORT keeps as
// <name>.bash. A layout without that file has the Bash under its own name and
// never comes here.
func portFor(name string, argv []string) program {
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		return nil
	}
	dir := filepath.Dir(exe)
	if _, err := os.Stat(filepath.Join(dir, name+".bash")); err != nil {
		return nil
	}
	if ported, ok := ports[name]; ok && ported.covers(argv[0], argv[1:]) {
		return ported.start
	}
	err = startShell(dir, name, argv)
	return func(*host.Host, string, []string) int {
		fmt.Fprintf(os.Stderr, "%s.bash: %v\n", name, err)
		return 126
	}
}

// startShell replaces this process. The Bash reads the name it was started
// under, so it is started through a link of that name, and it does its own
// environment entry, so it gets the caller's environment.
func startShell(dir, name string, argv []string) error {
	links := filepath.Join(dir, "by-name.bash")
	if err := os.MkdirAll(links, 0o755); err != nil {
		return err
	}
	link := filepath.Join(links, filepath.Base(argv[0]))
	err := os.Symlink(filepath.Join("..", name+".bash"), link)
	if err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return syscall.Exec("/usr/bin/bash", append([]string{"/usr/bin/bash", "-p", link}, argv[1:]...), os.Environ())
}
