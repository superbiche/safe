package runprobe

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runhistory"
	"github.com/superbiche/safe/internal/strictjson"
)

// A review can suggest removal only when both the status and the complete
// single response agree. Keep this list aligned with both shell gates.
var infrastructure = []string{"socket_unavailable", "socket_auth_failed", "socket_rate_limited", "socket_error", "osv_unavailable"}

func classify(raw []byte, code int) (string, runhistory.AuditResult) {
	a := runhistory.AuditResult{Exit: code, Causes: json.RawMessage("[]")}
	doc, err := strictjson.ParseObject(raw)
	if err != nil || !utf8.Valid(raw) || json.Unmarshal(doc["verdict"], &a.Verdict) != nil {
		return "unknown", a
	}
	var causes []string
	if field, ok := doc["warn_causes"]; ok {
		if json.Unmarshal(field, &causes) != nil || causes == nil || slices.Contains(causes, "") {
			return "unknown", a
		}
		a.Causes = field
	}
	switch {
	case code == 0 && a.Verdict == "GO" && len(causes) == 0:
		return "removable", a
	case code == 20 && a.Verdict == "BLOCK":
		return "review-urgent", a
	case code == 10 && a.Verdict == "WARN":
		for _, cause := range causes {
			if !slices.Contains(infrastructure, cause) {
				return "keep", a
			}
		}
	}
	return "unknown", a
}

// The roots record's bin can point elsewhere in a development checkout.
// Only the sibling of this executable is an auditor.
func Auditor() (string, error) {
	return sibling("safe-audit")
}

func sibling(name string) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(real), name), nil
}

// SignHostExport keeps the operator's terminal and process group. Only the
// sibling runner can perform the existing signing and publication workflow.
func SignHostExport(r roots.Roots, stdin io.Reader, stdout, stderr io.Writer) error {
	path, err := sibling("safe-run")
	if err != nil {
		return err
	}
	return signHostExport(path, r, stdin, stdout, stderr)
}

func signHostExport(path string, r roots.Roots, stdin io.Reader, stdout, stderr io.Writer) error {
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		return os.ErrInvalid
	}
	cmd := exec.Command(path, "--no-init", "host-allow", "export", "--sign")
	cmd.Env = environment(r)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	return cmd.Run()
}

// Command isolates a reporter subprocess and kills its process group on
// timeout so a descendant cannot hold the output pipe open indefinitely.
func Command(ctx context.Context, r roots.Roots, path string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = environment(r)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if err == syscall.ESRCH {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.WaitDelay = time.Second
	return cmd
}

// Audit runs a single check with closed stdin.
func Audit(ctx context.Context, r roots.Roots, auditor string, args ...string) ([]byte, int) {
	raw, err := Command(ctx, r, auditor, args...).Output()
	if ctx.Err() != nil {
		return nil, 124
	}
	if err == nil {
		return raw, 0
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() >= 0 {
		return raw, exit.ExitCode()
	}
	return nil, 127
}

func Review(ctx context.Context, r roots.Roots, rows []runhistory.Entry, timeout time.Duration) {
	auditor, err := Auditor()
	if err != nil {
		auditor = ""
	}
	for i := range rows {
		e := &rows[i]
		if e.Status != "unaudited" || ctx.Err() != nil {
			continue
		}
		deadline, cancel := context.WithTimeout(ctx, timeout)
		raw, code := Audit(deadline, r, auditor, "--no-init", "package-audit", e.Name+"@"+e.Version, "--ecosystem", e.Ecosystem, "--json")
		cancel()
		e.Status, e.Audit = classify(raw, code)
	}
}
