package main

import (
	"bytes"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/superbiche/safe/internal/scancache"
)

// Discovery may produce more filenames than fit in argv. Each record is
// three NUL-terminated fields. A final marker distinguishes a complete list
// from a writer which stopped between records.
func cacheInputs(root string, stdin io.Reader) (scancache.Inputs, bool) {
	in := scancache.Inputs{Root: root, Tools: make(map[string]string)}
	raw, err := io.ReadAll(stdin)
	if err != nil || !bytes.HasSuffix(raw, []byte("end\x00")) {
		return in, false
	}
	fields := bytes.Split(raw, []byte{0})
	if len(fields)%3 != 2 || string(fields[len(fields)-2]) != "end" {
		return in, false
	}
	for i := 0; i < len(fields)-2; i += 3 {
		tag, a, b := string(fields[i]), string(fields[i+1]), string(fields[i+2])
		if a == "" {
			return in, false
		}
		switch tag {
		case "tool":
			if _, exists := in.Tools[a]; exists {
				return in, false
			}
			in.Tools[a] = b
		case "root", "file":
			if b != "" {
				return in, false
			}
			if tag == "root" {
				in.Roots = append(in.Roots, a)
			} else {
				in.Files = append(in.Files, a)
			}
		case "filter":
			n, err := strconv.Atoi(b)
			if err != nil || n < 0 || in.Filter != nil || (a != "00" && a != "01" && a != "10" && a != "11") {
				return in, false
			}
			in.Filter = &scancache.Filter{HasNamespace: a[0] == '1', Filtered: a[1] == '1', Omitted: n, Locks: map[string]string{}, Directories: map[string]string{}}
		case "lock", "directory":
			if in.Filter == nil || b == "" {
				return in, false
			}
			mapping := in.Filter.Locks
			if tag == "directory" {
				mapping = in.Filter.Directories
			}
			if _, exists := mapping[a]; exists {
				return in, false
			}
			mapping[a] = b
		default:
			return in, false
		}
	}
	return in, true
}

// scan-cache key MACHINE TARGET ROOT
// scan-cache (store|replay) MACHINE TARGET KEY DIRECTORY SNAPSHOT
// The shell treats a miss, including a failed key derivation, as no cache.
func scanCache(args []string, stdin io.Reader, stdout io.Writer) int {
	if len(args) < 4 {
		return 2
	}
	req := scancache.Request{Machine: args[1], Target: args[2]}
	if args[0] == "key" && len(args) == 4 {
		in, ok := cacheInputs(args[3], stdin)
		if !ok {
			return 2
		}
		binding, err := req.Bind(in)
		if err != nil {
			return 1
		}
		if _, err = fmt.Fprintf(stdout, "%s:%s\n", binding.Key, binding.Paths); err != nil {
			return 1
		}
		return 0
	}
	if len(args) != 6 || (args[0] != "store" && args[0] != "replay") {
		return 2
	}
	entry := scancache.Entry{Request: req, Key: args[3], Directory: args[4]}
	path, err := entry.Path()
	if err != nil {
		return 2
	}
	snapshot := args[5]
	if args[0] == "store" {
		raw, err := readReportFile(snapshot)
		if err != nil || entry.Store(raw, time.Now()) != nil {
			return 1
		}
		return 0
	}
	raw, err := readReportFile(path)
	if err != nil {
		return 1
	}
	summary, err := entry.Replay(raw, time.Now())
	if err != nil {
		return 1
	}
	if writeReportFile(snapshot, func(w io.Writer) error { _, err := w.Write(raw); return err }) != nil {
		return 1
	}
	if _, err = io.WriteString(stdout, summary); err != nil {
		return 1
	}
	return 0
}
