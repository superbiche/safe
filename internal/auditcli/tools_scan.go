package auditcli

import (
	"flag"
	"io"
)

// ToolsScan describes the full core invocation. The auditor supplies
// defaults before the caller's arguments. Parse that combined argv once.
type ToolsScan struct {
	CacheDir, Out, Host, Dir, Mise, Syft, Grype, ToolPath string
	Publish                                               bool
}

func ParseToolsScan(args []string) (ToolsScan, bool) {
	var p ToolsScan
	fs := flag.NewFlagSet("tools-scan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&p.CacheDir, "cache-dir", "", "")
	fs.BoolVar(&p.Publish, "publish", false, "")
	fs.StringVar(&p.Out, "out", "", "")
	fs.StringVar(&p.Host, "host", "", "")
	fs.StringVar(&p.Dir, "dir", "", "")
	fs.StringVar(&p.Mise, "mise", "", "")
	fs.StringVar(&p.Syft, "syft", "", "")
	fs.StringVar(&p.Grype, "grype", "", "")
	fs.StringVar(&p.ToolPath, "tool-path", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || p.CacheDir == "" || (p.Out != "" && !p.Publish) {
		return ToolsScan{}, false
	}
	return p, true
}
