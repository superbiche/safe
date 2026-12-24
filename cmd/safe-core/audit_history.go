package main

import (
	"errors"
	"io"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/superbiche/safe/internal/scanreport"
	"github.com/superbiche/safe/internal/treescan"
)

func auditHistory(args []string, out io.Writer) int {
	if len(args) == 2 && args[0] == "since" {
		expr, err := scanreport.SinceExpression(args[1])
		if err != nil || expr == "" {
			return 2
		}
		return writeToolFields(out, []string{"date", expr})
	}
	if len(args) != 4 || !filepath.IsAbs(args[1]) {
		return 2
	}
	data := args[1]
	var text string
	switch args[0] {
	case "status":
		if !filepath.IsAbs(args[2]) || args[3] == "" {
			return 2
		}
		text = treescan.StatusText(args[2], data, args[3])
	case "diff":
		if args[2] == "" || strings.ContainsAny(args[2], "\r\n") {
			return 2
		}
		var cutoff *int64
		if args[3] != "" {
			epoch, err := strconv.ParseInt(args[3], 10, 64)
			if err != nil {
				return 2
			}
			cutoff = &epoch
		}
		// Only an explicit "empty" on a successful read requests a first scan.
		// Neither a silent core nor an exit status alone can trigger one.
		var err error
		text, err = scanreport.Compare(data, args[2], cutoff)
		switch {
		case errors.Is(err, scanreport.ErrNoScan):
			text = "empty"
		case errors.Is(err, scanreport.ErrNoPrevious):
			text = "no-previous"
		case err != nil:
			return 3
		}
	default:
		return 2
	}
	if _, err := io.WriteString(out, text); err != nil {
		return 3
	}
	return 0
}
