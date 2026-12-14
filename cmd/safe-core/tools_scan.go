package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/auditcli"
	"github.com/superbiche/safe/internal/toolscan"
)

const toolsScanUsage = "safe-core: usage: safe-core tools-scan --cache-dir <dir> [--publish [--out <file>]] [--host <name>] [--dir <dir>] [--mise <bin>] [--syft <bin>] [--grype <bin>]"

// toolsScan prints the report, or with --publish writes it to the Sync/state
// bus and prints nothing: the operator reads it where Vigie surfaces it.
// A report carrying an error is still written, then exits 3.
func toolsScan(args []string, stdout, stderr io.Writer) int {
	plan, ok := auditcli.ParseToolsScan(args)
	if !ok {
		fmt.Fprintln(stderr, toolsScanUsage)
		return 2
	}

	// the operator's home is the roots record's (ticket 1682, B2): not HOME, not the passwd entry
	rts, rerr := loadRoots()
	if rerr != nil {
		fmt.Fprintln(stderr, rerr)
		return 100
	}
	home := rts.Home
	if plan.Host == "" {
		h, err := os.Hostname()
		if err != nil || h == "" {
			fmt.Fprintf(stderr, "safe-core: tools-scan: cannot name this host: %v\n", err)
			return 3
		}
		plan.Host, _, _ = strings.Cut(h, ".")
	}
	if plan.Dir == "" {
		plan.Dir = home
	}
	if plan.Publish && plan.Out == "" {
		if home == "" {
			fmt.Fprintln(stderr, "safe-core: tools-scan: no home directory for the default --out")
			return 3
		}
		plan.Out = filepath.Join(home, "Sync", "state", "tool-vulns", plan.Host+".json")
	}

	r := toolscan.Scan(context.Background(), toolscan.Options{
		Mise:     plan.Mise,
		Syft:     plan.Syft,
		Grype:    plan.Grype,
		ToolPath: plan.ToolPath,
		Dir:      plan.Dir,
		CacheDir: plan.CacheDir,
		Home:     home,
		Host:     plan.Host,
		Producer: "safe-core " + version,
		Now:      time.Now,
	})

	if plan.Publish {
		if err := toolscan.Publish(r, plan.Out); err != nil {
			fmt.Fprintf(stderr, "safe-core: tools-scan: publish %s: %v\n", plan.Out, err)
			return 3
		}
	} else {
		encoder := json.NewEncoder(stdout)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(r); err != nil {
			fmt.Fprintf(stderr, "safe-core: tools-scan: write JSON: %v\n", err)
			return 3
		}
	}
	if r.Error != nil {
		fmt.Fprintf(stderr, "safe-core: tools-scan: %s\n", *r.Error)
		return 3
	}
	return 0
}
