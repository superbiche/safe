// Package runprobe supplies trusted tool locations, environments and
// observations for the native runner. Status never starts a package.
package runprobe

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runconfig"
	"github.com/superbiche/safe/internal/runhistory"
)

const Version = "0.2.0"

// tool is a system tool's path. When it is missing the plain path makes the
// start fail as any other failed start.
func tool(name string) string {
	if path, err := host.Tool(name); err == nil {
		return path
	}
	return "/usr/bin/" + name
}

// TestRunnerConstants checks the version and ordered image set against Bash.
const (
	NodeDefault   = "docker.io/library/node:24"
	NodeAlternate = "docker.io/library/node:22"
)

var imageForRole = map[string]string{
	"npm":      NodeDefault,
	"npm-alt":  NodeAlternate,
	"bun":      "docker.io/oven/bun:1.3.14",
	"uv":       "ghcr.io/astral-sh/uv:python3.14-bookworm-slim",
	"uv-alt":   "ghcr.io/astral-sh/uv:python3.12-bookworm-slim",
	"pipx":     "docker.io/library/python:3.14",
	"pipx-alt": "docker.io/library/python:3.12",
}

// SandboxImage accepts only roles defined by the runner.
func SandboxImage(role string) string { return imageForRole[role] }

var images = []string{
	SandboxImage("npm"),
	SandboxImage("npm-alt"),
	SandboxImage("bun"),
	SandboxImage("uv"),
	SandboxImage("uv-alt"),
	SandboxImage("pipx"),
	SandboxImage("pipx-alt"),
}

// PodmanPath never searches the caller's PATH.
func PodmanPath() string {
	for _, dir := range strings.Split(host.SystemPath(), ":") {
		if path := dir + "/podman"; executable(path) {
			return path
		}
	}
	return ""
}

// PodmanEnvironment keeps configured network settings. Only an explicit
// network + proxy request can override proxies with the caller's values,
// which the runner passes as NAME=value.
func PodmanEnvironment(r roots.Roots, cfg runconfig.Config, proxies []string) []string {
	env := environment(r)
	for _, pair := range registryEnv(cfg) {
		key, value, _ := strings.Cut(pair, "=")
		env = append(env, pair)
		if strings.HasSuffix(key, "_proxy") {
			env = append(env, strings.ToUpper(key)+"="+value)
		}
	}
	for _, pair := range proxies {
		name, value, _ := strings.Cut(pair, "=")
		if value = strings.TrimRight(value, "\n"); value != "" {
			env = append(env, name+"="+value)
		}
	}
	return env
}

func executable(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && syscall.Access(path, 1) == nil
}

const wrapperHeaderLimit = 4096

// Match safe_run_is_wrapper: only the first two lines of the first
// 4096 bytes, stopping at NUL. An execute-only binary cannot be a script.
func wrapperHeader(path string) ([][]byte, error) {
	if err := syscall.Access(path, 4); err != nil {
		if errors.Is(err, syscall.EACCES) && executable(path) {
			return nil, nil
		}
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(f, wrapperHeaderLimit))
	if err != nil || (len(raw) == 0 && info.Size() > 0) {
		return nil, os.ErrInvalid
	}
	header, _, _ := bytes.Cut(raw, []byte{0})
	lines := bytes.SplitN(header, []byte{'\n'}, 3)
	return lines[:min(2, len(lines))], nil
}

func wrapper(path string) (bool, error) {
	lines, err := wrapperHeader(path)
	if err != nil {
		return false, err
	}
	for _, line := range lines {
		if bytes.Contains(line, []byte("# safe-gate-wrapper")) {
			return true, nil
		}
	}
	return false, nil
}

// Only wrappers are skipped. A relative or unclassifiable candidate
// stops the search even when another manager appears later on PATH.
func manager(path string) (string, string) {
	for _, dir := range strings.Split(path, ":") {
		if dir == "" {
			dir = "."
		}
		p := strings.TrimSuffix(dir, "/") + "/mise"
		if !executable(p) {
			continue
		}
		skip, err := wrapper(p)
		if err != nil {
			return "unreadable", strconv.QuoteToASCII(p)
		}
		if skip {
			continue
		}
		if !filepath.IsAbs(p) {
			return "relative", ""
		}
		return "mise", p
	}
	return "missing", ""
}

// The probes get a constructed environment, never the caller's container
// configuration. The caller's PATH is used only to locate mise.
func environment(r roots.Roots) []string {
	env := []string{"PATH=" + host.SystemPath(), "LC_ALL=C", "HOME=" + r.Home, "TMPDIR=" + r.Cache + "/tmp"}
	if d := "/run/user/" + strconv.Itoa(os.Getuid()); isDir(d) {
		env = append(env, "XDG_RUNTIME_DIR="+d)
	}
	for _, name := range []string{"CODEX_THREAD_ID", "CODEX_CI", "CLAUDECODE", "OPENCODE", "TERM", "NO_COLOR"} {
		if value, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+value)
		}
	}
	return env
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

type output struct{ buf bytes.Buffer }

func (b *output) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > 65536 {
		return 0, io.ErrShortWrite
	}
	return b.buf.Write(p)
}

func probe(env []string, path string, args ...string) (string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = env
	cmd.WaitDelay = time.Second
	var out output
	cmd.Stdout = &out
	if cmd.Run() != nil {
		return "", false
	}
	line := strings.TrimRight(out.buf.String(), "\n")
	if strings.ContainsAny(line, "\x00\r\n") {
		return "", false
	}
	return line, true
}

func Collect(r roots.Roots) (runhistory.Probes, error) {
	return collect(r, host.SystemPath(), os.Getenv("PATH"))
}

// CollectFrom locates mise through the caller's PATH, which the runner keeps
// aside from its own environment.
func CollectFrom(r roots.Roots, callerPath string) (runhistory.Probes, error) {
	return collect(r, host.SystemPath(), callerPath)
}

func collect(r roots.Roots, system, caller string) (runhistory.Probes, error) {
	var p runhistory.Probes
	cfg, err := runconfig.Read(r.Config + "/run/config.json")
	if err != nil {
		return p, err
	}
	providers := []struct{ name, tool string }{{"npx", "node"}, {"bunx", "bun"}, {"uvx", "uv"}}
	for _, k := range providers {
		path, err := cfg.Setting(k.name)
		if err != nil {
			return p, err
		}
		row := runhistory.Runner{Name: k.name}
		if filepath.IsAbs(path) && !strings.Contains(path, "/.volta/") && executable(path) {
			row.Source, row.Path = "linked", path
		}
		p.Runners = append(p.Runners, row)
	}
	env := environment(r)
	for _, dir := range strings.Split(system, ":") {
		podman := dir + "/podman"
		if !executable(podman) {
			continue
		}
		p.Podman, _ = probe(env, podman, "--version")
		for _, name := range images {
			_, ok := probe(env, podman, "image", "exists", name)
			p.Images = append(p.Images, runhistory.Image{Name: name, Present: ok})
		}
		break
	}

	var source, path string
	for i, k := range providers {
		row := &p.Runners[i]
		if row.Source == "linked" {
			continue
		}
		if source == "" {
			source, path = manager(caller)
		}
		if source != "mise" {
			row.Source, row.Path = source, path
			continue
		}
		row.Source = "missing"
		answer, ok := probe(env, path, "which", k.name, "--tool="+k.tool)
		if !ok {
			continue
		}
		if providerPath(answer, k.tool) {
			row.Source, row.Path = "mise", answer
		}
	}
	return p, nil
}

func providerPath(answer, tool string) bool {
	if !filepath.IsAbs(answer) || strings.ContainsAny(answer, "\r\n") || !executable(answer) {
		return false
	}
	real, err := filepath.EvalSymlinks(answer)
	return err == nil && strings.Contains(real, "/installs/"+tool+"/")
}

// HostNPX resolves the configured executable first, then asks only Node's
// provider. Unlike status, resolution runs in the delegate environment.
func HostNPX(saved, caller string, env []string) (string, string) {
	if saved != "" && !strings.Contains(saved, "/.volta/") {
		if !filepath.IsAbs(saved) {
			return "relative-runner", ""
		}
		if executable(saved) {
			return "linked", saved
		}
	}
	source, path := manager(caller)
	if source != "mise" {
		return source, path
	}
	answer, ok := probe(env, path, "which", "npx", "--tool=node")
	if !ok || !providerPath(answer, "node") {
		return "missing", ""
	}
	return "mise", answer
}
