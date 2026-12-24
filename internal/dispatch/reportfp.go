package dispatch

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/fpreport"
	"github.com/superbiche/safe/internal/host"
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

// ReportFP files a refusal the caller believes is wrong, with the evidence of
// a fresh check. It changes nothing the gate reads.
func ReportFP(h *host.Host, args []string) int {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprintln(h.Stdout, fpUsage)
		return 0
	}
	opt, ok := fpArgs(args)
	if !ok {
		h.Errorf(fpUsage)
		return 2
	}
	// The auditor is told nothing of the tracker.
	api := tracker{url: h.Caller.Get("FIBERY_API_BASE_URL"), token: h.Caller.Get("FIBERY_ROUTE_TOKEN")}
	h.Caller.Unset("FIBERY_API_BASE_URL", "FIBERY_ROUTE_TOKEN")
	check := []string{"package-audit", opt.spec, "--json"}
	if opt.ecosystem != "" {
		check = append(check, "--ecosystem", opt.ecosystem)
	}
	ctx, stop := host.Stoppable()
	defer stop()
	raw, err := h.Sibling(ctx, "safe-audit", check...).Output()
	if code := host.Stopped(ctx); code != 0 {
		return code
	}
	// The exit status is the verdict: only a missing document is a failure.
	code := host.ExitCode(err)
	note, err := fpreport.Note(raw, opt.spec, opt.source, time.Now().Format(time.DateOnly), h.Roots.Data+"/audit/checks", code)
	if err != nil {
		return fail(h, "report-fp: the check produced no readable JSON evidence (exit %d). Nothing was written.", code)
	}
	return deliverFP(ctx, h, api, opt, note)
}

var taskURL = regexp.MustCompile(`^https://superbiche\.fibery\.io/Superbiche/Tasks/[1-9][0-9]*$`)

// tracker is where the operator's tasks are, as their environment names it.
type tracker struct{ url, token string }

func deliverFP(ctx context.Context, h *host.Host, api tracker, opt fpOptions, note string) int {
	// Only the operator's installation can receive the report: the caller's PATH
	// is never searched.
	r := h.Roots
	liaison := r.Home + "/.local/bin/liaison"
	rc := 0
	info, err := os.Stat(liaison)
	if !opt.local && api.url != "" && api.token != "" && err == nil && info.Mode().IsRegular() && syscall.Access(liaison, 1) == nil {
		deadline, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		cmd := runprobe.Command(deadline, r, liaison, "fibery", "--workspace", "superbiche", "create", "--db", "Superbiche/Tasks",
			"--name", "Suspected false positive for "+opt.spec, "--set", "Project=safe", "--no-initiative", "--body-file", "-", "--signer", "safe report-fp")
		cmd.Dir = r.Home
		cmd.Env = append(cmd.Env, "FIBERY_API_BASE_URL="+api.url, "FIBERY_ROUTE_TOKEN="+api.token)
		// A killed pipe producer must never leave the tracker reading a valid
		// prefix. Give it a complete private file as stdin, already unlinked.
		if url := createFP(cmd, r.Cache+"/tmp", note); url != "" {
			if _, err := fmt.Fprintln(h.Stdout, url); err != nil {
				return 1
			}
			return 0
		}
		h.Errorf("safe: report-fp: task creation unconfirmed. Check Fibery before retrying.")
		rc = 1
	}
	if n, err := io.WriteString(h.Stdout, note); err != nil || n != len(note) {
		return 1
	}
	h.Errorf("safe: report-fp: complete note printed to stdout")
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
