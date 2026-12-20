//go:build linux

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

func parseEnvFD(text string) (int, bool) {
	fd, err := strconv.Atoi(text)
	return fd, err == nil && fd >= 3 && fd <= 1<<31-1
}

// Read the complete environment from a pipe and close it before starting a
// child. Never include any bytes from the environment in an error.
func readEnvFD(fd int) ([]string, error) {
	return readEnvPipe(fd, nil)
}

// A producer that stopped at an entry boundary must not supply a valid
// prefix. The launcher writes a non-environment field only on success.
func launchEnvironment() ([]string, error) {
	return readEnvPipe(3, []byte("run-launch/1\x00"))
}

func readEnvPipe(fd int, trailer []byte) ([]string, error) {
	var stat syscall.Stat_t
	if err := syscall.Fstat(fd, &stat); err != nil || stat.Mode&syscall.S_IFMT != syscall.S_IFIFO {
		return nil, errors.New("environment descriptor is not a pipe")
	}
	file := os.NewFile(uintptr(fd), "environment pipe")
	defer file.Close()
	const limit = 2 << 20 // Linux's maximum combined argv and environment size at the usual stack limit.
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(raw) > limit {
		return nil, errors.New("cannot read environment pipe within the size limit")
	}
	if !bytes.HasSuffix(raw, trailer) {
		return nil, errors.New("incomplete environment")
	}
	raw = bytes.TrimSuffix(raw, trailer)
	if len(raw) > 0 && raw[len(raw)-1] != 0 {
		return nil, errors.New("environment pipe is missing its final NUL")
	}
	return parseEnv(raw)
}

func parseEnv(raw []byte) ([]string, error) {
	env := []string{}
	seen := map[string]bool{}
	if len(raw) == 0 {
		return env, nil
	}
	for _, entry := range bytes.Split(bytes.TrimSuffix(raw, []byte{0}), []byte{0}) {
		key, _, ok := strings.Cut(string(entry), "=")
		if !ok || key == "" || seen[key] {
			return nil, errors.New("environment contains an invalid or duplicate entry")
		}
		seen[key] = true
		env = append(env, string(entry))
	}
	return env, nil
}

func envExec(args []string, stderr io.Writer) int {
	const usage = "safe-core: usage: safe-core env-exec --env-fd <n> [--count <entries> --chdir <dir>] -- <absolute-command> [<arg>...]"
	if len(args) < 4 || args[0] != "--env-fd" {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	fd, ok := parseEnvFD(args[1])
	if !ok {
		fmt.Fprintln(stderr, "safe-core: env-exec: invalid environment descriptor")
		return 2
	}
	args = args[2:]
	want, dir := -1, ""
	if args[0] == "--count" {
		if len(args) < 6 || args[2] != "--chdir" || args[3] == "" {
			fmt.Fprintln(stderr, usage)
			return 2
		}
		n, err := strconv.Atoi(args[1])
		if err != nil || n <= 0 {
			fmt.Fprintln(stderr, usage)
			return 2
		}
		want, dir, args = n, args[3], args[4:]
	}
	if args[0] != "--" || !filepath.IsAbs(args[1]) {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	env, err := readEnvFD(fd)
	if err != nil {
		fmt.Fprintln(stderr, "safe-core: env-exec:", err)
		return 125
	}
	// A producer may fail at a field boundary and leave a valid prefix.
	// The lane always supplies at least PATH. Check completeness before
	// changing directory or starting a runtime.
	if want != -1 && len(env) != want {
		fmt.Fprintln(stderr, "safe-core: env-exec: unexpected environment size")
		return 125
	}
	if dir != "" && dir != "." {
		if err := os.Chdir(dir); err != nil {
			fmt.Fprintln(stderr, "safe-core: env-exec: cannot enter working directory")
			return 125
		}
	}
	if err := syscall.Exec(args[1], args[1:], env); err != nil {
		fmt.Fprintln(stderr, "safe-core: env-exec:", err)
	}
	return 125
}
