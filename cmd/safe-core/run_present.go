package main

import (
	"encoding/json"
	"io"
	"strings"

	"github.com/superbiche/safe/internal/runcli"
	"github.com/superbiche/safe/internal/runhistory"
	"github.com/superbiche/safe/internal/runprobe"
	"github.com/superbiche/safe/internal/strictjson"
)

// A successful pipe read alone proves neither that the producer finished
// nor that it produced the requested report. Consume the shell's status
// trailer and validate the whole document before writing either channel.
func runPresent(args []string, in io.Reader, receipt, stderr io.Writer) int {
	out := reportOutput(3)
	if out == nil {
		return 3
	}
	if len(args) == 2 && args[1] == "--static" {
		return presentInfo(args[0], out, receipt)
	}
	return presentReport(args, in, out, stderr, receipt)
}

// These answers need no producer, store access or caller input.
func presentInfo(kind string, out io.WriteCloser, receipt io.Writer) int {
	var body, code string
	switch kind {
	case "version":
		body, code = runnerVersionLine, "0"
	case "help":
		body, code = runcli.Help, "0"
	case "missing":
		body, code = runcli.Help, "1"
	default:
		out.Close()
		return 3
	}
	return deliverReport(kind, code, body, "", out, io.Discard, receipt)
}

func presentReport(args []string, in io.Reader, out io.WriteCloser, stderr, receipt io.Writer) int {
	f, ok := toolFields(in)
	if !ok || len(args) == 0 || len(f) != 7 ||
		f[1] != args[0] || f[5] != "end" || f[6] != "rc=0" {
		out.Close()
		return 3
	}
	code, body := f[2], f[3]
	// Unsigned transfers carry a checksum in place of the diagnostic.
	// Their producer writes any warnings directly to stderr.
	if args[0] == "export" || args[0] == "private-export" {
		if len(args) != 1 || f[0] != "run-transfer/1" || !validExport(args[0], code, body, f[4]) {
			out.Close()
			return 3
		}
		return deliverReport(args[0], code, body, "", out, stderr, receipt)
	}
	diagnostic := f[4]
	if f[0] != "run-report/1" || !validReport(args, code, body, diagnostic) {
		out.Close()
		return 3
	}
	return deliverReport(args[0], code, body, diagnostic, out, stderr, receipt)
}

func deliverReport(kind, code, body, diagnostic string, out io.WriteCloser, stderr, receipt io.Writer) int {
	n, err := io.WriteString(out, body)
	if closeErr := out.Close(); closeErr != nil || err != nil || n != len(body) {
		code = "1"
	} else if n, err := io.WriteString(stderr, diagnostic); err != nil || n != len(diagnostic) {
		code = "1"
	}
	return writeToolFields(receipt, []string{"run-present/1", kind, code})
}

func validReport(args []string, code, body, diagnostic string) bool {
	kind := args[0]
	var header string
	switch kind {
	case "status":
		if len(args) != 2 || args[1] != runprobe.Version {
			return false
		}
		header = runnerVersionLine
	case "review":
		if len(args) != 3 || (args[1] != "0" && args[1] != "1") || (args[2] != "0" && args[2] != "1") {
			return false
		}
		header = "ENTRY "
	case "private-registry", "private-json":
		if len(args) != 1 {
			return false
		}
	default:
		header = runhistory.ListHeader(kind)
		if len(args) != 1 || header == "" {
			return false
		}
	}
	// A conflict has a usable table. A failed digest can likewise
	// accompany a complete foreground review.
	if kind == "private-registry" && (code == "0" || code == "1") {
		if body == "" {
			return code == "0" && diagnostic == runInfo+"no private registries\n" ||
				code == "1" && diagnostic != ""
		}
		return (strings.HasPrefix(body, "local\t") || strings.HasPrefix(body, "followed (")) &&
			strings.HasSuffix(body, "\n") && (code == "0" && diagnostic == "" ||
			code == "1" && strings.HasPrefix(diagnostic, "CONFLICT: "))
	}
	switch code {
	case "0":
	case "130":
		return kind == "review" && body == ""
	case "1":
		if body == "" {
			return diagnostic != ""
		}
		if diagnostic == "" || kind != "review" || args[2] != "1" {
			return false
		}
	case "100", "2", "3":
		return body == "" && diagnostic != "" && (code == "100" ||
			code == "2" && kind == "block" || code == "3" && kind == "one-shot-project")
	default:
		return false
	}
	if !strings.HasSuffix(body, "\n") {
		return false
	}
	if kind == "private-json" {
		obj, err := strictjson.ParseObject([]byte(body))
		return err == nil && len(obj) == 2 && isArray(obj["registries"]) && isArray(obj["conflicts"])
	}
	if kind == "review" && args[1] == "1" {
		return strings.HasPrefix(body, "{\n") && strings.HasSuffix(body, "\n}\n") && json.Valid([]byte(body))
	}
	return strings.HasPrefix(body, header)
}

func isArray(raw json.RawMessage) bool {
	// ParseObject already validated the complete JSON document.
	return len(raw) != 0 && raw[0] == '['
}
