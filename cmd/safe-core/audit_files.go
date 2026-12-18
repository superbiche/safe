package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/superbiche/safe/internal/auditfiles"
	"github.com/superbiche/safe/internal/grypedb"
)

func auditFiles(args []string, in io.Reader, out io.Writer) int {
	if len(args) == 1 && args[0] == "grype-clean" {
		r, err := loadRoots()
		if err != nil || grypedb.Clean(r.Home, time.Now()) != nil {
			return 3
		}
		return 0
	}
	if len(args) < 2 {
		return 2
	}
	var docs []auditfiles.Document
	switch args[0] {
	case "scratch":
		if len(args) != 2 {
			return 2
		}
		if err := auditfiles.Scratch(args[1], in, out); err != nil {
			return 3
		}
		return 0
	case "check":
		if len(args) != 2 {
			return 2
		}
		if _, err := io.WriteString(out, auditfiles.CheckResult(args[1])); err != nil {
			return 3
		}
		return 0
	case "publish":
		if len(args) != 5 && len(args) != 6 {
			return 2
		}
		docs = []auditfiles.Document{
			{Source: args[1], Destination: args[2]},
			{Source: args[3], Destination: args[4]},
		}
		if len(args) == 6 {
			docs = append(docs, auditfiles.Document{Source: args[3], Destination: args[5]})
		}
	case "deliver":
		if len(args) != 3 {
			return 2
		}
		docs = []auditfiles.Document{{Source: args[1], Destination: args[2]}}
	default:
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGHUP, syscall.SIGTERM)
	defer stop()
	if i, err := auditfiles.Publish(ctx, docs); err != nil {
		if ctx.Err() != nil {
			return 130
		}
		return 3 + i
	}
	if _, err := fmt.Fprint(out, "published"); err != nil {
		return 3
	}
	return 0
}
