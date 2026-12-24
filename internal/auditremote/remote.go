// Package auditremote runs a copy of safe on another machine of the operator,
// over their OpenSSH. The programs come from the PATH of this process, which is
// the system one, and only ssh and scp get the session settings.
package auditremote

import (
	"context"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// Session holds the settings reserved for ssh and scp.
type Session struct{ Home, Socket string }

type client struct {
	session       Session
	host, timeout string
	stderr        io.Writer
}

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }

func (c client) ssh(ctx context.Context, command string, out io.Writer) error {
	return c.command(ctx, "ssh", nil, out, c.host, command).Run()
}

func (c client) command(ctx context.Context, tool string, in io.Reader, out io.Writer, operands ...string) *exec.Cmd {
	args := []string{"-o", "BatchMode=yes", "-o", "ConnectTimeout=" + c.timeout, "-o", "ConnectionAttempts=1"}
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
	// scp can have its own ssh child. Stop them together on cancellation.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if err == syscall.ESRCH {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.WaitDelay = 2 * time.Second
	return cmd
}
