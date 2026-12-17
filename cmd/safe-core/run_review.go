package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runhistory"
	"github.com/superbiche/safe/internal/runprobe"
)

// The two log paths and optional digest directory come from the runner's
// roots. Probe data and package names stay off argv.
func runReview(args []string, in io.Reader, out io.Writer) int {
	drop := args[0] == "drop"
	if drop {
		if len(args) != 2 || !filepath.IsAbs(args[1]) {
			return 2
		}
	} else if len(args) != 5 || !filepath.IsAbs(args[1]) || !filepath.IsAbs(args[2]) || (args[3] != "json" && args[3] != "human") || (args[4] != "" && !filepath.IsAbs(args[4])) {
		return 2
	}
	words, ok := toolFields(in)
	if !ok || len(words) < 1 || words[0] == "" {
		return 3
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGHUP, syscall.SIGTERM)
	defer stop()
	if drop {
		if len(words) != 1 {
			return 3
		}
		changed, err := runhistory.Drop(ctx, args[1], words[0])
		if err != nil {
			return 3
		}
		state := "unchanged"
		if changed {
			state = "dropped"
		}
		return writeToolFields(out, []string{"drop", state})
	}
	rows, ok := reviewEntries(words[1:])
	if !ok {
		return 3
	}
	count, body, rc := reviewReport(ctx, words[0], rows, args[1], args[2], args[3] == "json", args[4])
	if body == "" {
		return rc
	}
	header := "review"
	if rc == 4 {
		header = "failed"
	} else if args[4] != "" {
		header = "written:" + strconv.Itoa(count)
	}
	if writeToolFields(out, []string{header, body}) != 0 {
		return 3
	}
	return rc
}

func reviewEntries(words []string) ([]runhistory.Entry, bool) {
	const width = 9
	if len(words)%width != 0 {
		return nil, false
	}
	rows := make([]runhistory.Entry, 0, len(words)/width)
	for len(words) > 0 {
		w := words[:width]
		words = words[width:]
		age, err := strconv.ParseInt(w[4], 10, 64)
		if err != nil || w[0] == "" || w[1] == "" {
			return nil, false
		}
		exit, err := strconv.Atoi(w[6])
		if err != nil || exit < -1 || exit > 255 || !json.Valid([]byte(w[8])) {
			return nil, false
		}
		rows = append(rows, runhistory.Entry{
			Name: w[0], Version: w[1], Ecosystem: w[2], Added: w[3], AgeDays: age, Status: w[5],
			Audit: runhistory.AuditResult{Exit: exit, Verdict: w[7], Causes: json.RawMessage(w[8])},
		})
	}
	return rows, true
}

// Both front ends render and publish the very same review.
func reviewReport(ctx context.Context, generated string, rows []runhistory.Entry, hostLog, gateLog string, asJSON bool, dir string) (int, string, int) {
	report, err := runhistory.NewReview(generated, rows, hostLog, gateLog)
	if ctx.Err() != nil {
		return 0, "", 130
	}
	if err != nil {
		return 0, "", 3
	}
	var body string
	if asJSON {
		data, err := report.JSON()
		if err != nil {
			return 0, "", 3
		}
		body = string(data)
	} else {
		body = report.Human()
	}
	rc := 0
	if dir != "" && report.Publish(ctx, dir) != nil {
		// Still return the foreground report if its optional copy failed.
		rc = 4
	}
	if ctx.Err() != nil {
		return 0, "", 130
	}
	return report.Summary.Removable + report.Summary.Urgent, body, rc
}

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
	count, body, rc := reviewReport(ctx, stamp, rows, r.Data+"/audit/host-allow-log.jsonl", r.Data+"/run/audit.log", slices.Contains(roles, "--json"), dir)
	if rc == 130 {
		return rc
	}
	if body == "" {
		fmt.Fprintln(stderr, runError+"cannot render host-allow review")
		return 1
	}
	if n, err := io.WriteString(out, body); err != nil || n != len(body) {
		return 1
	}
	if dir != "" {
		files := dir + "/host-allow-digest.json and " + dir + "/host-allow-digest.md"
		if rc != 0 {
			fmt.Fprintln(stderr, runError+"digest: cannot publish "+files+"; check the directory and retry")
			return 1
		}
		shown := strconv.Itoa(count)
		if count == 0 {
			shown = "nothing"
		}
		fmt.Fprintln(stderr, "\033[36msafe run:\033[0m digest: "+shown+" actionable; wrote "+files)
	}
	return 0
}
