// Package auditremote runs the auditor's existing OpenSSH commands. The
// caller supplies the gate's system PATH and passes session settings separately.
package auditremote

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/superbiche/safe/internal/staging"
)

// Session holds the settings reserved for ssh and scp.
type Session struct{ Home, Socket string }

type client struct {
	session       Session
	host, timeout string
	stderr        io.Writer
}

var seconds = regexp.MustCompile(`^[0-9]{1,5}$`)

// Run accepts TIMEOUT OP HOST followed by the operation's operands.
// Only the terminal path may request a tty. No process runs a local shell.
func (s Session) Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) < 4 || !seconds.MatchString(args[0]) || strings.Trim(args[0], "0") == "" || args[2] == "" || strings.HasPrefix(args[2], "-") {
		return 2
	}
	c := client{s, args[2], args[0], stderr}
	op, params := args[1], args[3:]
	var err error
	switch {
	case (op == "batch" || op == "capture" || op == "terminal") && len(params) == 1:
		command := params[0]
		if op != "batch" {
			command = "bash -lc " + quote(command)
		}
		// Batch probes and captures take the command in argv. They must
		// never read the operator's terminal or consume a surrounding loop.
		if op != "terminal" {
			stdin = nil
		}
		err = c.ssh(ctx, op == "terminal", command, stdin, stdout)
	case op == "bundle" && len(params) == 1:
		err = c.upload(ctx, params[0], true, func(dir string) error {
			return c.ssh(ctx, false, installCommand(dir), nil, stdout)
		})
	case op == "direct" && len(params) == 2,
		op == "tunnel" && len(params) == 3,
		op == "stage" && len(params) == 4:
		target, dest := params[0], params[1]
		if target == "" || !filepath.IsAbs(dest) || filepath.Clean(dest) != dest {
			return 2
		}
		command := "bash -s -- " + quote(target)
		switch op {
		case "stage":
			mode, fallback := params[2], params[3]
			if (mode != "deps" && mode != "source" && mode != "full") || (fallback != "0" && fallback != "1") {
				return 2
			}
			err = c.receive(ctx, command+" "+mode+" "+fallback, stdin, dest)
		case "direct":
			err = c.receive(ctx, command, stdin, dest, "osv.json", "grype.json", "sbom.json", "ecosystem-audits.json")
		case "tunnel":
			err = c.upload(ctx, params[2], false, func(dir string) error {
				return c.receive(ctx, command+" "+quote(dir)+" 1", stdin, dest, "sbom.json")
			})
		}
		if err == nil && ctx.Err() == nil {
			_, err = io.WriteString(stdout, "staged\n")
		}
	default:
		return 2
	}
	if ctx.Err() != nil {
		return 130
	}
	if err == nil {
		return 0
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			return 128 + int(status.Signal())
		}
		return exit.ExitCode()
	}
	// Child diagnostics use stderr directly. Avoid printing command text,
	// archive contents, or remote output on local transport errors.
	fmt.Fprintf(stderr, "safe-core: remote %s failed\n", op)
	if errors.Is(err, exec.ErrNotFound) {
		return 127
	}
	return 3
}

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }

func (c client) ssh(ctx context.Context, terminal bool, command string, in io.Reader, out io.Writer) error {
	return c.run(ctx, "ssh", terminal, in, out, c.host, command)
}

func (c client) run(ctx context.Context, tool string, terminal bool, in io.Reader, out io.Writer, operands ...string) error {
	return c.command(ctx, tool, terminal, in, out, operands...).Run()
}

func (c client) command(ctx context.Context, tool string, terminal bool, in io.Reader, out io.Writer, operands ...string) *exec.Cmd {
	args := []string{"-o", "BatchMode=yes"}
	if terminal {
		args = []string{"-t"}
	}
	args = append(args, "-o", "ConnectTimeout="+c.timeout, "-o", "ConnectionAttempts=1")
	if tool == "scp" {
		args = append(args, "-q")
	}
	args = append(args, "--")
	cmd := exec.CommandContext(ctx, tool, append(args, operands...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = in, out, c.stderr
	env := cmd.Environ()
	cmd.Env = env[:0]
	for _, entry := range env {
		if !strings.HasPrefix(entry, "HOME=") && !strings.HasPrefix(entry, "SSH_AUTH_SOCK=") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env, "HOME="+c.session.Home)
	if c.session.Socket != "" {
		cmd.Env = append(cmd.Env, "SSH_AUTH_SOCK="+c.session.Socket)
	}
	if !terminal {
		// scp can have its own ssh child. Stop the batch together on cancellation.
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error {
			err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			if err == syscall.ESRCH {
				return os.ErrProcessDone
			}
			return err
		}
	}
	cmd.WaitDelay = 2 * time.Second
	return cmd
}

// The sender may emit a valid archive and still fail. Wait for its exit
// status before handing the private spool to the atomic tree writer.
func (c client) receive(ctx context.Context, command string, in io.Reader, dest string, files ...string) error {
	f, err := os.CreateTemp(filepath.Dir(dest), ".transfer-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err = c.ssh(ctx, false, command, in, f); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return staging.ArchiveFiles(dest, contextReader{ctx, f}, files...)
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(b []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(b)
}
