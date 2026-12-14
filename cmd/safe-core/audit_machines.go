package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/superbiche/safe/internal/auditmachine"
)

func auditMachines(args []string, out io.Writer) int {
	if len(args) < 2 || !filepath.IsAbs(args[1]) {
		return 2
	}
	ms, err := auditmachine.Load(args[1])
	if err != nil {
		return 3
	}
	switch args[0] {
	case "counts":
		if len(args) != 2 {
			return 2
		}
		n, l, s := ms.Counts()
		_, err = fmt.Fprintln(out, n, l, s)
	case "local":
		if len(args) != 2 {
			return 2
		}
		_, err = io.WriteString(out, ms.Local())
	case "get":
		if len(args) != 4 {
			return 2
		}
		m := ms.Lookup(args[2])
		var value string
		switch args[3] {
		case "kind":
			value = m.Kind
		case "host":
			value = m.Host
		case "root":
			value = m.Root
		default:
			return 2
		}
		_, err = io.WriteString(out, value)
	case "targets":
		targets, e := ms.Targets(args[2:])
		if e != nil {
			return 2
		}
		return writeMachinePlan(out, nil, targets)
	default:
		return 2
	}
	if err != nil {
		return 3
	}
	return 0
}

func writeMachinePlan(out io.Writer, fields []string, targets []auditmachine.Machine) int {
	w := bufio.NewWriter(out)
	for _, field := range fields {
		w.WriteString(field)
		w.WriteByte(0)
	}
	for _, m := range targets {
		fmt.Fprintf(w, "machine\x00%s\x00%s\x00%s\x00%s\x00%t\x00", m.Name, m.Kind, m.Host, m.Root, m.Configured)
	}
	w.WriteString("end\x00")
	if w.Flush() != nil {
		return 3
	}
	return 0
}

func auditStrategy(args []string, out io.Writer) int {
	if len(args) != 4 {
		return 2
	}
	rc, err := strconv.Atoi(args[3])
	if err != nil {
		return 2
	}
	action, err := auditmachine.Next(args[0], args[1], args[2], rc)
	if err != nil {
		return 2
	}
	if _, err = io.WriteString(out, action); err != nil {
		return 3
	}
	return 0
}

// Cache commands distinguish a successful empty answer from a read failure.
// Missing lists have an explicit prefix so a silent core cannot report success.
func auditTools(args []string, in io.Reader, out io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "resolve", "report", "required", "absent", "detect", "management-mise":
			return auditResolve(args, in, out)
		}
	}
	if len(args) == 1 && args[0] == "probe" {
		data, err := io.ReadAll(in)
		if err != nil {
			return 3
		}
		entry, err := auditmachine.ParseProbe(data)
		if err != nil || json.NewEncoder(out).Encode(entry) != nil {
			return 3
		}
		return 0
	}
	if len(args) < 2 || !filepath.IsAbs(args[1]) {
		return 2
	}
	op, file := args[0], args[1]
	switch op {
	case "ensure":
		if len(args) != 2 {
			return 2
		}
		if auditmachine.Ensure(file) != nil {
			return 3
		}
		return 0
	case "update":
		if len(args) != 4 || (args[3] != "local" && args[3] != "ssh" && args[3] != "replace") {
			return 2
		}
		data, err := io.ReadAll(in)
		if err != nil {
			return 3
		}
		changed, err := auditmachine.Update(file, args[2], data, args[3] == "local")
		if err != nil {
			return 3
		}
		result := "current"
		if changed {
			result = "written"
		}
		if _, err = io.WriteString(out, result); err != nil {
			return 3
		}
		return 0
	case "names", "has", "path", "missing", "missing-core":
	default:
		return 2
	}
	cache, err := auditmachine.ReadCache(file)
	if err != nil {
		return 3
	}
	var value string
	switch {
	case op == "names" && len(args) == 2:
		value = strings.Join(cache.Names(), ", ")
	case op == "has" && len(args) == 3:
		if !cache.Has(args[2]) {
			return 1
		}
	case op == "path" && len(args) == 4, op == "missing" && len(args) >= 3, op == "missing-core" && len(args) == 3:
		entry, err := cache.Get(args[2])
		if err != nil {
			return 3
		}
		if op == "path" {
			value = entry.Path(args[3])
		} else {
			tools := args[3:]
			if op == "missing-core" {
				tools = auditmachine.CoreTools()
			}
			value = "missing|" + strings.Join(entry.Missing(tools), " ")
		}
	default:
		return 2
	}
	if _, err = io.WriteString(out, value); err != nil {
		return 3
	}
	return 0
}
