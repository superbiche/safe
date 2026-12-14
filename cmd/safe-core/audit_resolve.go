package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/superbiche/safe/internal/auditmachine"
)

// Paths, including the caller's possibly empty PATH, are NUL-delimited.
// No input comes from the core's environment. Every stream ends explicitly.
func toolFields(in io.Reader) ([]string, bool) {
	data, err := io.ReadAll(in)
	f := strings.Split(string(data), "\x00")
	if err != nil || len(f) < 2 || f[len(f)-1] != "" || f[len(f)-2] != "end" {
		return nil, false
	}
	return f[:len(f)-2], true
}

func auditResolve(args []string, in io.Reader, out io.Writer) int {
	f, ok := toolFields(in)
	if !ok {
		return 3
	}
	if args[0] == "required" && len(args) == 1 {
		return writeToolFields(out, auditmachine.Requirements(f))
	}
	if len(args) < 5 || len(f) < 2 {
		return 2
	}
	caller := f[0]
	f = f[1:]
	i := 0
	for i < len(f) && f[i] != "" {
		i++
	}
	if i == len(f) {
		return 3
	}
	r, err := auditmachine.NewResolver(args[1], args[4], caller, f[:i])
	if err != nil {
		return 3
	}
	f = f[i+1:]
	if args[0] == "management-mise" && len(args) == 5 && len(f) == 0 {
		if _, err := io.WriteString(out, r.ManagementMise()); err != nil {
			return 3
		}
		return 0
	}
	if args[0] == "detect" && len(args) == 5 && len(f) == 0 {
		if json.NewEncoder(out).Encode(r.Detect()) != nil {
			return 3
		}
		return 0
	}
	lookup := args[0] == "resolve" && len(args) == 7 && len(f) == 0
	report := args[0] == "report" && (len(args) == 5 || len(args) == 8) && len(f)%3 == 0
	absent := args[0] == "absent" && len(args) == 5
	if !lookup && !report && !absent {
		return 2
	}
	if report || absent || r.Class(args[5]) == "probed" {
		machine := ""
		if lookup {
			machine = args[6]
		}
		if machine == "" {
			// Match detect_local_machine_name. An unreadable target list
			// must not disable local lookups or the diagnostic report.
			machine = "local"
			if ms, err := auditmachine.Load(args[2]); err == nil {
				machine = ms.Local()
			}
		}
		// An absent or unreadable cache does not suppress the directory probe.
		if cache, e := auditmachine.ReadCache(args[3]); e == nil {
			r.Cached, _ = cache.Get(machine)
		}
	}
	if absent {
		for _, name := range f {
			if !commandName.MatchString(name) {
				return 3
			}
		}
		return writeToolFields(out, r.Missing(f))
	}
	if lookup {
		_, err = fmt.Fprintf(out, "%s|%s", r.Class(args[5]), r.Resolve(args[5]))
	} else {
		var answers []auditmachine.Delegate
		for len(f) > 0 {
			answers = append(answers, auditmachine.Delegate{Name: f[0], Status: f[1], Path: f[2]})
			f = f[3:]
		}
		doc, e := r.Report(answers)
		if e != nil {
			return 3
		}
		if len(args) == 5 {
			enc := json.NewEncoder(out)
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			err = enc.Encode(doc)
		} else {
			err = doc.Render(out, args[5], args[6], args[7])
		}
	}
	if err != nil {
		return 3
	}
	return 0
}
