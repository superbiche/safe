package main

import (
	"fmt"
	"io"

	"github.com/superbiche/safe/internal/auditmachine"
)

func auditBundle(args []string, in io.Reader, out, errOut io.Writer) int {
	var err error
	switch {
	case len(args) == 2 && args[0] == "create":
		f, ok := toolFields(in)
		if !ok || len(f) < 2 || (len(f)-2)%3 != 0 {
			return 3
		}
		var tools []auditmachine.BundleTool
		for i := 2; i < len(f); i += 3 {
			tools = append(tools, auditmachine.BundleTool{Name: f[i], Source: f[i+1], Version: f[i+2]})
		}
		if err = auditmachine.CreateBundle(args[1], f[0], f[1], tools); err != nil {
			fmt.Fprintf(errOut, "safe-core: scanner bundle: %v\n", err)
		}
	case len(args) == 3 && (args[0] == "install" || args[0] == "prepare"):
		err = auditmachine.InstallBundle(args[1], args[2], args[0] == "prepare")
	default:
		return 2
	}
	if err != nil {
		return 3
	}
	if _, err = fmt.Fprintln(out, "ok"); err != nil {
		return 3
	}
	return 0
}
