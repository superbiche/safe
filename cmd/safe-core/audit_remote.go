package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/superbiche/safe/internal/auditremote"
)

// The helper script needs stdin. Use a separate pipe for the layout's
// operator home and optional agent socket. Neither belongs in the core's
// environment or arguments. Close the pipe before starting any child.
func auditRemote(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGHUP, syscall.SIGTERM)
	defer stop()
	f := os.NewFile(3, "OpenSSH settings")
	if f == nil {
		return 2
	}
	session, ok := readSSHSettings(f)
	if !ok {
		return 2
	}
	return session.Run(ctx, args, stdin, stdout, stderr)
}

func readSSHSettings(f *os.File) (auditremote.Session, bool) {
	defer f.Close()
	var empty auditremote.Session
	info, err := f.Stat()
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		return empty, false
	}
	const limit = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(raw) > limit {
		return empty, false
	}
	fields := bytes.SplitN(raw, []byte{0}, 3)
	if len(fields) != 3 || len(fields[2]) != 0 || !filepath.IsAbs(string(fields[0])) {
		return empty, false
	}
	return auditremote.Session{Home: string(fields[0]), Socket: string(fields[1])}, true
}
