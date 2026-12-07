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
	if len(args) < 4 || args[0] != "--env-fd" || args[2] != "--" || !filepath.IsAbs(args[3]) {
		fmt.Fprintln(stderr, "safe-core: usage: safe-core env-exec --env-fd <n> -- <absolute-command> [<arg>...]")
		return 2
	}
	fd, ok := parseEnvFD(args[1])
	if !ok {
		fmt.Fprintln(stderr, "safe-core: env-exec: invalid environment descriptor")
		return 2
	}
	env, err := readEnvFD(fd)
	if err != nil {
		fmt.Fprintln(stderr, "safe-core: env-exec:", err)
		return 125
	}
	if err := syscall.Exec(args[3], args[3:], env); err != nil {
		fmt.Fprintln(stderr, "safe-core: env-exec:", err)
	}
	return 125
}
