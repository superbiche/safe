package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/fpreport"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runprobe"
	"github.com/superbiche/safe/internal/strictjson"
)

const fpUsage = "usage: safe report-fp <spec> [--ecosystem <eco>] [--source <agent>] [--stdout]"

type fpOptions struct {
	spec, ecosystem, source string
	local                   bool
}

func fpArgs(args []string) (fpOptions, bool) {
	o := fpOptions{source: "agent"}
	for len(args) > 0 {
		word := args[0]
		args = args[1:]
		switch word {
		case "--stdout":
			o.local = true
		case "--source", "--ecosystem":
			if len(args) == 0 || strings.HasPrefix(args[0], "-") || args[0] == "" {
				return o, false
			}
			if word == "--source" {
				o.source = args[0]
			} else {
				o.ecosystem = args[0]
			}
			args = args[1:]
		default:
			if word == "" || strings.HasPrefix(word, "-") || o.spec != "" {
				return o, false
			}
			o.spec = word
		}
	}
	for _, s := range []string{o.spec, o.source, o.ecosystem} {
		if !utf8.ValidString(s) || strings.ContainsAny(s, "\r\n\t\x00") || strings.Contains(s, "://") {
			return o, false
		}
	}
	return o, o.spec != ""
}

func reportFP(args []string, out, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprintln(out, fpUsage)
		return 0
	}
	opt, ok := fpArgs(args)
	if !ok {
		fmt.Fprintln(stderr, fpUsage)
		return 2
	}
	r, err := loadRoots()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 100
	}
	auditor, err := runprobe.Auditor()
	if err != nil {
		fmt.Fprintln(stderr, "safe: report-fp: cannot locate safe-audit. Rerun install.sh")
		return 100
	}
	check := []string{"package-audit", opt.spec, "--json"}
	if opt.ecosystem != "" {
		check = append(check, "--ecosystem", opt.ecosystem)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGHUP, syscall.SIGTERM)
	defer stop()
	raw, status := runprobe.Audit(ctx, r, auditor, check...)
	if ctx.Err() != nil {
		return 130
	}
	loc, err := systemZone()
	if err != nil {
		fmt.Fprintln(stderr, "safe: report-fp: cannot read system time zone")
		return 1
	}
	note, err := fpreport.Note(raw, opt.spec, opt.source, time.Now().In(loc).Format(time.DateOnly), r.Data+"/audit/checks", status)
	if err != nil {
		fmt.Fprintf(stderr, "safe: report-fp: the check produced no readable JSON evidence (exit %d). Nothing was written.\n", status)
		return 1
	}
	return deliverFP(ctx, r, opt, note, out, stderr)
}

var taskURL = regexp.MustCompile(`^https://superbiche\.fibery\.io/Superbiche/Tasks/[1-9][0-9]*$`)

func deliverFP(ctx context.Context, r roots.Roots, opt fpOptions, note string, out, stderr io.Writer) int {
	// Only the operator's installation can receive the report. Never search the
	// caller's PATH or forward the tracker environment to the audit.
	liaison := r.Home + "/.local/bin/liaison"
	base, token := os.Getenv("FIBERY_API_BASE_URL"), os.Getenv("FIBERY_ROUTE_TOKEN")
	rc := 0
	info, err := os.Stat(liaison)
	if !opt.local && base != "" && token != "" && err == nil && info.Mode().IsRegular() && syscall.Access(liaison, 1) == nil {
		deadline, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		cmd := runprobe.Command(deadline, r, liaison, "fibery", "--workspace", "superbiche", "create", "--db", "Superbiche/Tasks",
			"--name", "Suspected false positive for "+opt.spec, "--set", "Project=safe", "--no-initiative", "--body-file", "-", "--signer", "safe report-fp")
		cmd.Dir = r.Home
		cmd.Env = append(cmd.Env, "FIBERY_API_BASE_URL="+base, "FIBERY_ROUTE_TOKEN="+token)
		// A killed pipe producer must never leave the tracker reading a valid
		// prefix. Give it a complete private file as stdin, already unlinked.
		if url := createFP(cmd, r.Cache+"/tmp", note); url != "" {
			if _, err := fmt.Fprintln(out, url); err != nil {
				return 1
			}
			return 0
		}
		fmt.Fprintln(stderr, "safe: report-fp: task creation unconfirmed. Check Fibery before retrying.")
		rc = 1
	}
	if n, err := io.WriteString(out, note); err != nil || n != len(note) {
		return 1
	}
	fmt.Fprintln(stderr, "safe: report-fp: complete note printed to stdout")
	return rc
}

func createFP(cmd *exec.Cmd, tmp, note string) string {
	if os.MkdirAll(tmp, 0700) != nil {
		return ""
	}
	f, err := os.CreateTemp(tmp, ".report-fp-")
	if err != nil {
		return ""
	}
	defer f.Close()
	if os.Remove(f.Name()) != nil {
		return ""
	}
	if n, err := f.WriteString(note); err != nil || n != len(note) {
		return ""
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return ""
	}
	cmd.Stdin = f
	raw, err := cmd.Output()
	if err != nil {
		return ""
	}
	doc, err := strictjson.ParseObject(raw)
	var url string
	if err != nil || json.Unmarshal(doc["url"], &url) != nil || !taskURL.MatchString(url) {
		return ""
	}
	return url
}
