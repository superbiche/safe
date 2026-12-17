package main

import (
	"context"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/superbiche/safe/internal/runstore"
)

// Never receive store data in argv. No file writes or signing here.
func runHostExport(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 0 {
		return 2
	}
	f, ok := toolFields(in)
	if !ok || len(f) != 4 {
		return 3
	}
	doc, err := runstore.HostExport(f[0], []byte(f[1]), []byte(f[2]), []byte(f[3]))
	if err != nil {
		return 3
	}
	return writeToolFields(out, []string{"host-export", string(doc)})
}

// Both files travel over stdin, including their final line breaks. The
// runner uses GPG armor, so neither file can contain a raw NUL.
func runSignedExport(args []string, in io.Reader, out io.Writer) int {
	if len(args) == 3 && args[0] == "prepare" {
		fields, ok := toolFields(in)
		if !ok || len(fields) != 1 {
			return 3
		}
		doc, err := runstore.SignedHostExport([]byte(fields[0]), args[1], args[2])
		if err != nil {
			return 1
		}
		return writeToolFields(out, []string{"signed-host", string(doc)})
	}
	if len(args) != 4 || args[0] != "publish" || args[3] == "" ||
		(args[1] != "host-allow" && args[1] != "private-registries") {
		return 2
	}
	fields, ok := toolFields(in)
	if !ok || len(fields) != 2 {
		return 3
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGHUP, syscall.SIGTERM)
	defer stop()
	// Preserve the spelling of --out, including relative paths and link/..
	if err := runstore.PublishSigned(ctx, args[3], args[1], args[2], []byte(fields[0]), []byte(fields[1])); err != nil {
		return 1
	}
	return writeToolFields(out, []string{"published", args[1], args[2]})
}
