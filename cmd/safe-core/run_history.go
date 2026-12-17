package main

import (
	"io"
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/superbiche/safe/internal/runhistory"
)

func runHistory(args []string, in io.Reader, out io.Writer) int {
	if len(args) == 0 {
		return 2
	}
	switch args[0] {
	case "follow":
		if len(args) != 2 || (args[1] != "host-allow" && args[1] != "private-registry") {
			return 2
		}
		events, ok := toolFields(in)
		if !ok {
			return 3
		}
		message, status, err := runhistory.FollowSummary(args[1], events)
		if err != nil {
			return 3
		}
		return writeToolFields(out, []string{"follow:" + args[1] + ":" + strconv.Itoa(status), message})
	case "append":
		if len(args) != 3 || (args[1] != "audit" && args[1] != "execution") || !filepath.IsAbs(args[2]) {
			return 2
		}
		fields, ok := toolFields(in)
		if !ok || runhistory.Append(args[2], args[1], fields) != nil {
			return 3
		}
		return writeToolFields(out, []string{"appended", args[1]})
	case "list":
		if len(args) == 2 && args[1] == "one-shot-project" {
			if words, ok := toolFields(in); !ok || len(words) != 0 {
				return 3
			}
			r, err := loadRoots()
			if err != nil {
				return 3
			}
			body, err := projectList(r)
			if err != nil {
				return writeToolFields(out, []string{"untrusted:one-shot-project", projectListError(err)})
			}
			return writeToolFields(out, []string{"list:one-shot-project", body})
		}
		if len(args) != 2 || (args[1] != "host-allow" && args[1] != "scripts-allow" && args[1] != "block") {
			return 2
		}
		words, ok := toolFields(in)
		if !ok || len(words) != 1 || !filepath.IsAbs(words[0]) {
			return 3
		}
		body, err := runhistory.List(args[1], words[0])
		if err == os.ErrNotExist && args[1] == "block" {
			return writeToolFields(out, []string{"missing:block", ""})
		}
		if err != nil {
			return writeToolFields(out, []string{"unreadable:" + args[1], ""})
		}
		return writeToolFields(out, []string{"list:" + args[1], body})
	case "review", "drop":
		return runReview(args, in, out)
	case "since":
		if len(args) != 1 {
			return 2
		}
		words, ok := toolFields(in)
		if !ok || len(words) != 1 {
			return 3
		}
		expr, err := runhistory.Since(words[0])
		if err != nil {
			return writeToolFields(out, []string{"invalid", ""})
		}
		return writeToolFields(out, []string{"date", expr})
	case "audit":
		if len(args) != 4 || !filepath.IsAbs(args[1]) || (args[2] != "0" && args[2] != "1") {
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
		file, err := os.OpenFile(args[1], os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return 3
		}
		defer file.Close()
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() {
			return 3
		}
		// A stream can legitimately be empty. Announce it only after opening
		// the file, and report any subsequent I/O error via the process status.
		if _, err := io.WriteString(out, "audit\x00"); err != nil {
			return 3
		}
		if runhistory.Audit(file, out, args[2] == "1", cutoff) != nil {
			return 3
		}
		return 0
	case "status":
		if len(args) != 5 || args[1] == "" || !filepath.IsAbs(args[2]) || !filepath.IsAbs(args[3]) || !filepath.IsAbs(args[4]) {
			return 2
		}
		fields, ok := toolFields(in)
		if !ok {
			return 3
		}
		probes, ok := readRunProbes(fields)
		if !ok {
			return 3
		}
		return writeToolFields(out, []string{"status", runhistory.Status(args[1], args[2], args[3], args[4], probes)})
	default:
		return 2
	}
}

// Each probe appears once in display order. A truncated group cannot
// silently become a missing tool.
func readRunProbes(f []string) (runhistory.Probes, bool) {
	var p runhistory.Probes
	if len(f) == 0 {
		return p, false
	}
	switch f[0] {
	case "absent":
		f = f[1:]
	case "podman":
		const images = 7
		if len(f) < 2+2*images {
			return p, false
		}
		p.Podman, f = f[1], f[2:]
		for range images {
			if f[0] == "" || (f[1] != "0" && f[1] != "1") {
				return p, false
			}
			p.Images = append(p.Images, runhistory.Image{Name: f[0], Present: f[1] == "1"})
			f = f[2:]
		}
	default:
		return p, false
	}
	for _, name := range []string{"npx", "bunx", "uvx"} {
		if len(f) < 3 || f[0] != name {
			return p, false
		}
		switch f[1] {
		case "linked", "mise", "unreadable":
			if f[2] == "" {
				return p, false
			}
		case "relative", "missing":
			if f[2] != "" {
				return p, false
			}
		default:
			return p, false
		}
		p.Runners = append(p.Runners, runhistory.Runner{Name: name, Source: f[1], Path: f[2]})
		f = f[3:]
	}
	return p, len(f) == 0
}
