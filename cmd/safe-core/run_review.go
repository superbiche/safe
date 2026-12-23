package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runhistory"
	"github.com/superbiche/safe/internal/runprobe"
)

func nativeReview(r roots.Roots, roles []string, out, stderr io.Writer, timeout time.Duration) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGHUP, syscall.SIGTERM)
	defer stop()
	loc, err := systemZone()
	if err != nil {
		fmt.Fprintln(stderr, runError+"cannot read system time zone")
		return 1
	}
	path := r.Config + "/run/host-allow.json"
	rows, err := runhistory.ReviewPins(path, time.Now().In(loc))
	if err != nil {
		fmt.Fprintln(stderr, runError+"host-allow file is unreadable or malformed: "+path)
		return 1
	}
	if !slices.Contains(roles, "--no-audit") {
		runprobe.Review(ctx, r, rows, timeout)
	}
	if ctx.Err() != nil {
		return 130
	}
	dir := ""
	if slices.Contains(roles, "--digest") {
		dir = r.Config + "/audit"
	}
	stamp := time.Now().In(loc).Format("2006-01-02T15:04:05-07:00")
	report, err := runhistory.NewReview(stamp, rows, r.Data+"/audit/host-allow-log.jsonl", r.Data+"/run/audit.log")
	if ctx.Err() != nil {
		return 130
	}
	var body string
	if err == nil {
		if slices.Contains(roles, "--json") {
			var data []byte
			data, err = report.JSON()
			body = string(data)
		} else {
			body = report.Human()
		}
	}
	if err != nil || body == "" {
		fmt.Fprintln(stderr, runError+"cannot render host-allow review")
		return 1
	}
	// A failed optional digest must not hide the foreground report.
	var publishErr error
	if dir != "" {
		publishErr = report.Publish(ctx, dir)
	}
	if ctx.Err() != nil {
		return 130
	}
	if n, err := io.WriteString(out, body); err != nil || n != len(body) {
		return 1
	}
	if dir != "" {
		files := dir + "/host-allow-digest.json and " + dir + "/host-allow-digest.md"
		if publishErr != nil {
			fmt.Fprintln(stderr, runError+"digest: cannot publish "+files+"; check the directory and retry")
			return 1
		}
		count := report.Summary.Removable + report.Summary.Urgent
		shown := strconv.Itoa(count)
		if count == 0 {
			shown = "nothing"
		}
		fmt.Fprintln(stderr, "\033[36msafe run:\033[0m digest: "+shown+" actionable; wrote "+files)
	}
	return 0
}
