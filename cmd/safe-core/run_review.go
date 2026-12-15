package main

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/superbiche/safe/internal/runhistory"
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
	report, err := runhistory.NewReview(words[0], rows, args[1], args[2])
	if err != nil || ctx.Err() != nil {
		return 3
	}
	var body string
	if args[3] == "json" {
		data, err := report.JSON()
		if err != nil {
			return 3
		}
		body = string(data)
	} else {
		body = report.Human()
	}
	header := "review"
	rc := 0
	if args[4] != "" {
		if report.Publish(ctx, args[4]) != nil {
			// The foreground report is still useful if its optional copy failed.
			header, rc = "failed", 4
		} else {
			header = "written:" + strconv.Itoa(report.Summary.Removable+report.Summary.Urgent)
		}
	}
	if ctx.Err() != nil {
		return 130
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
