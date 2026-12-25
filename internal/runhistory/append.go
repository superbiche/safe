package runhistory

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/superbiche/safe/internal/laneredact"
)

// jq writes these Unicode characters literally and escapes DEL. Match
// escaped backslashes first so a literal "\u2028" stays literal.
var jqJSON = strings.NewReplacer(
	"\\\\", "\\\\", "\\u2028", "\u2028", "\\u2029", "\u2029",
	"\\ufffd", "\ufffd", "\x7f", "\\u007f",
)

// Append formats a whole record before opening the destination. The shell
// supplies the local timestamp and the fields over a private pipe.
func Append(path, kind string, fields []string) error {
	if !filepath.IsAbs(path) {
		return os.ErrInvalid
	}
	fields = slices.Clone(fields)
	for i := range fields {
		fields[i] = laneredact.Lines(fields[i])
	}
	var record []byte
	switch kind {
	case "audit":
		if len(fields) != 7 {
			return os.ErrInvalid
		}
		if fields[6] == "" {
			fields = fields[:6]
		}
		// The old command substitution stripped final LFs before replacing
		// CR/LF. Keep raw path bytes, including non-UTF-8, in this text log.
		line := strings.TrimRight(strings.Join(fields, " | "), "\n")
		record = []byte(strings.NewReplacer("\r", " ", "\n", " ").Replace(line) + "\n")
	case "execution":
		if len(fields) != 4 {
			return os.ErrInvalid
		}
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(struct {
			Timestamp string `json:"timestamp"`
			Package   string `json:"package"`
			Version   string `json:"version"`
			Runner    string `json:"runner"`
		}{fields[0], fields[1], fields[2], fields[3]}); err != nil {
			return err
		}
		record = []byte(jqJSON.Replace(b.String()))
	default:
		return os.ErrInvalid
	}
	// Preserve symlink/.. components in recorded roots.
	parent, _ := filepath.Split(path)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return err
	}
	// Follow existing regular-file links, but never create the target of
	// a dangling link. Another first writer can win the exclusive create.
	const flags = os.O_WRONLY | os.O_APPEND | syscall.O_NONBLOCK
	f, err := os.OpenFile(path, flags|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		info, statErr := os.Stat(path)
		if statErr != nil || !info.Mode().IsRegular() {
			return os.ErrInvalid
		}
		f, err = os.OpenFile(path, flags, 0)
	}
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return os.ErrInvalid
	}
	// Use a single append write. Do not retry an uncertain or short write.
	if _, err := f.Write(record); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
