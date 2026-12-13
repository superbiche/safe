package main

import (
	"bufio"
	"io"
	"path/filepath"

	"github.com/superbiche/safe/internal/discovery"
)

// scan-inputs private | locks | pip DIR | stage ROOT LIST
// Read NUL-terminated fields with a mandatory end record. The lock selector
// and local staging accept private mappings. Never interpret a short write as an
// empty selection or silently discard a mapping.
func scanInputs(args []string, stdin io.Reader, stdout io.Writer) int {
	if len(args) == 0 {
		return 2
	}
	switch args[0] {
	case "locks", "private":
		if len(args) != 1 {
			return 2
		}
	case "pip":
		if len(args) != 2 || !filepath.IsAbs(args[1]) {
			return 2
		}
	case "stage":
		if len(args) != 3 || !filepath.IsAbs(args[1]) || !filepath.IsAbs(args[2]) {
			return 2
		}
	default:
		return 2
	}
	in, ok := inputPaths(stdin, args[0])
	if !ok {
		return 3
	}
	var selected []discovery.Input
	switch args[0] {
	case "locks":
		selected = discovery.LockInputs(in.files, in.private)
	case "private":
		selected = discovery.PrivateInputs(in.files, in.roots)
	case "pip":
		selected = discovery.PipInputs(args[1], in.files)
	case "stage":
		if err := writeReportFile(args[2], func(w io.Writer) error {
			return discovery.WriteStageList(w, args[1], in.files)
		}); err != nil {
			return 3
		}
	}
	b := bufio.NewWriter(stdout)
	for _, item := range selected {
		if _, err := b.WriteString(item.Kind + "\x00" + item.Path + "\x00"); err != nil {
			return 3
		}
	}
	if _, err := b.WriteString("end\x00"); err != nil || b.Flush() != nil {
		return 3
	}
	return 0
}

type inputRequest struct {
	files, roots []string
	private      map[string]string
}

func inputPaths(stdin io.Reader, mode string) (inputRequest, bool) {
	r := bufio.NewReader(stdin)
	field := func() string {
		s, err := r.ReadString(0)
		if err != nil {
			return ""
		}
		return s[:len(s)-1]
	}
	in := inputRequest{private: make(map[string]string)}
	for {
		tag := field()
		if tag == "end" {
			_, err := r.ReadByte()
			return in, err == io.EOF
		}
		if tag == "" {
			return inputRequest{}, false
		}
		path := field()
		if !filepath.IsAbs(path) {
			return inputRequest{}, false
		}
		switch tag {
		case "file":
			in.files = append(in.files, path)
		case "root":
			if mode != "private" {
				return inputRequest{}, false
			}
			in.roots = append(in.roots, path)
		case "omit", "replace":
			_, exists := in.private[path]
			if exists || (mode != "locks" && !(mode == "local" && tag == "replace")) {
				return inputRequest{}, false
			}
			var replacement string
			if tag == "replace" {
				replacement = field()
				if !filepath.IsAbs(replacement) {
					return inputRequest{}, false
				}
			}
			in.private[path] = replacement
		default:
			return inputRequest{}, false
		}
	}
}
