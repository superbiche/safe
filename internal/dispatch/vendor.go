package dispatch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/host"
)

const vendorUsage = `usage: safe vendor update [--preset NAME] --name NAME --path PATH --reason TEXT \
                          [--rollback TEXT] [--version-cmd ARGS] -- COMMAND...

Runs a vendor-native update command while recording before/after binary hashes
under ~/.local/share/safe/vendor/audit.log.

--preset fills --name, --path (auto-detected on PATH), and --version-cmd for a
known vendor so you only supply --reason and the command. Explicit flags still
override the preset. Presets: claude, gh, op, uv, codex.

  safe vendor update --preset claude --reason "unlock /run-skill-generator" \
    -- claude install 2.1.205

Native vendor binaries are outside safe audit's registry scope; this is an
audit trail, not a gate. Disable each tool's in-app auto-update where possible
and run deliberate updates through this command. See docs/vendor.md.
`

var vendorPresets = []string{"claude", "gh", "op", "uv", "codex"}

// Vendor records the updates of programs that no registry carries.
func Vendor(h *host.Host, args []string) int {
	if len(args) == 0 {
		args = []string{"help"}
	}
	switch args[0] {
	case "update":
		return vendorUpdate(h, args[1:])
	case "-h", "--help", "help", "":
		fmt.Fprint(h.Stdout, vendorUsage)
		return 0
	}
	return fail(h, "unknown vendor subcommand: %s", args[0])
}

type vendorBinary struct {
	SHA256  *string        `json:"sha256"`
	Version *vendorVersion `json:"version"`
}

type vendorVersion struct {
	Code   int    `json:"exit_code"`
	Output string `json:"output"`
}

type vendorEntry struct {
	Timestamp string       `json:"timestamp"`
	Name      string       `json:"name"`
	Path      string       `json:"path"`
	Reason    string       `json:"reason"`
	Rollback  *string      `json:"rollback"`
	Command   []string     `json:"command"`
	Code      int          `json:"exit_code"`
	Before    vendorBinary `json:"before"`
	After     vendorBinary `json:"after"`
}

func vendorUpdate(h *host.Host, args []string) int {
	option := map[string]string{"--preset": "", "--name": "", "--path": "", "--reason": "", "--rollback": "", "--version-cmd": ""}
	var command []string
	for len(args) > 0 {
		word := args[0]
		args = args[1:]
		if word == "--" {
			command = args
			break
		}
		name, value, joined := strings.Cut(word, "=")
		if _, known := option[name]; !known {
			return fail(h, "unknown vendor update flag: %s", word)
		}
		if !joined {
			if len(args) == 0 {
				return fail(h, "vendor update: %s requires a value", name)
			}
			value, args = args[0], args[1:]
		}
		option[name] = value
	}

	if preset := option["--preset"]; preset != "" {
		if !slices.Contains(vendorPresets, preset) {
			return fail(h, "unknown vendor preset: %s (known: %s)", preset, strings.Join(vendorPresets, ", "))
		}
		for name, value := range map[string]string{"--name": preset, "--path": h.CallerTool(preset), "--version-cmd": "--version"} {
			if option[name] == "" {
				option[name] = value
			}
		}
		if option["--path"] == "" {
			return fail(h, "vendor preset '%s' could not find '%s' on PATH; pass --path explicitly", preset, preset)
		}
	}
	for _, name := range []string{"--name", "--path"} {
		if option[name] == "" {
			return fail(h, "vendor update requires %s (or --preset)", name)
		}
	}
	if option["--reason"] == "" {
		return fail(h, "vendor update requires --reason")
	}
	if len(command) == 0 {
		return fail(h, "vendor update requires -- COMMAND...")
	}

	entry := vendorEntry{Name: option["--name"], Path: option["--path"], Reason: option["--reason"], Command: command}
	if path, err := filepath.EvalSymlinks(entry.Path); err == nil {
		entry.Path = path
	}
	if path, err := filepath.Abs(entry.Path); err == nil {
		entry.Path = path
	}
	if text := option["--rollback"]; text != "" {
		entry.Rollback = &text
	}
	ctx, stop := host.Stoppable()
	defer stop()
	version := strings.Fields(option["--version-cmd"])
	entry.Before = vendorState(ctx, h, entry.Path, version)
	entry.Code = vendorRun(ctx, h, command)
	entry.After = vendorState(context.WithoutCancel(ctx), h, entry.Path, version)
	entry.Timestamp = time.Now().Format("2006-01-02T15:04:05-07:00")

	log, err := appendRecord(h.Roots.Data+"/vendor", entry)
	if err != nil {
		h.Errorf("safe: vendor update ran (exit %d) and could not be recorded: %v", entry.Code, err)
		return max(entry.Code, 1)
	}
	switch before, after := entry.Before.SHA256, entry.After.SHA256; {
	case entry.Code != 0:
		h.Errorf("safe: vendor update command exited %d; audit log: %s", entry.Code, log)
	case before == nil && after == nil || before != nil && after != nil && *before == *after:
		h.Errorf("safe: vendor update completed; tracked binary hash unchanged; audit log: %s", log)
	default:
		h.Errorf("safe: vendor update recorded %s -> %s", orNull(before), orNull(after))
		h.Errorf("safe: audit log: %s", log)
	}
	return entry.Code
}

func orNull(text *string) string {
	if text == nil {
		return "null"
	}
	return *text
}

// vendorRun starts the operator's own command the way their shell would.
func vendorRun(ctx context.Context, h *host.Host, command []string) int {
	path := h.CallerTool(command[0])
	if path == "" {
		h.Errorf("safe: %s: command not found", command[0])
		return 127
	}
	path, err := filepath.Abs(path)
	if err != nil {
		h.Errorf("safe: %s: %v", command[0], err)
		return 126
	}
	cmd := h.AsCaller(ctx, path, command[1:]...)
	cmd.Args[0] = command[0]
	cmd.Stdin, cmd.Stdout, cmd.Stderr = h.Stdin, h.Stdout, h.Stderr
	// The command receives the terminal's signals itself. Wait for how it ends.
	cmd.Cancel = func() error { return nil }
	return host.ExitCode(cmd.Run())
}

func vendorState(ctx context.Context, h *host.Host, path string, version []string) vendorBinary {
	var state vendorBinary
	if sum, err := hashFile(path); err == nil {
		state.SHA256 = &sum
	}
	if len(version) > 0 && host.Executable(path) {
		cmd := h.AsCaller(ctx, path, version...)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		code := host.ExitCode(cmd.Run())
		line, _, _ := strings.Cut(out.String(), "\n")
		state.Version = &vendorVersion{Code: code, Output: strings.ToValidUTF8(line, "?")}
	}
	return state
}

func hashFile(path string) (string, error) {
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
		return "", os.ErrInvalid
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// appendRecord adds one JSON line to dir/audit.log, in one write.
func appendRecord(dir string, entry any) (string, error) {
	var line bytes.Buffer
	encoder := json.NewEncoder(&line)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(entry); err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	path := dir + "/audit.log"
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		return "", err
	}
	_, err = file.Write(line.Bytes())
	if closed := file.Close(); err == nil {
		err = closed
	}
	return path, err
}
