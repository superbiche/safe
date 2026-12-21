package runhistory

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/strictjson"
)

type listFormat struct {
	widths []int
	header []string
	footer string
}

var lists = map[string]listFormat{
	"host-allow": {
		[]int{40, 8, 12}, []string{"PACKAGE", "ECO", "ADDED", "NOTES"},
		"\nnote: host-allow tier ONLY applies to npm/npx (uses --ignore-scripts).\n" +
			"      bunx/uvx/pipx invocations of these packages still go through the sandbox.\n",
	},
	"scripts-allow": {
		[]int{40, 12}, []string{"PACKAGE", "ADDED", "SCRIPTS"},
		"\nnote: grants apply to npm global installs in gated shells (npm >= 12 allow-scripts, strict).\n" +
			"      the global ignore-scripts default never changes.\n",
	},
	"block": {[]int{40}, []string{"PACKAGE", "ADDED"}, ""},
}

var projectFormat = listFormat{[]int{60, 26}, []string{"PROJECT", "ADDED", "STATE"}, ""}

// ListHeader returns the exact first line used by the renderer.
func ListHeader(kind string) string {
	format := lists[kind]
	if kind == "one-shot-project" {
		format = projectFormat
	}
	if len(format.header) == 0 {
		return ""
	}
	var b strings.Builder
	tableRow(&b, format.widths, format.header...)
	return b.String()
}

// Table widths match awk in the C locale (bytes, not runes).
func tableRow(b *strings.Builder, widths []int, fields ...string) {
	for i, s := range fields {
		b.WriteString(s)
		if i < len(widths) {
			b.WriteString(strings.Repeat(" ", max(0, widths[i]-len(s))+1))
		}
	}
	b.WriteByte('\n')
}

// List is a display projection only. A missing grant store under --no-init
// is empty. The block list has always required its file.
func List(kind, path string) (string, error) {
	format, ok := lists[kind]
	if !ok {
		return "", os.ErrInvalid
	}
	d, err := packages(path, kind == "block")
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString(ListHeader(kind))
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		var entry map[string]any
		if err != nil || !ok || d.Decode(&entry) != nil || entry == nil {
			return "", os.ErrInvalid
		}
		fields := listFields(kind, name, entry)
		if fields == nil {
			return "", os.ErrInvalid
		}
		for _, field := range fields {
			if strings.ContainsAny(field, "\x00\r\n\t") {
				return "", os.ErrInvalid
			}
		}
		tableRow(&b, format.widths, fields...)
	}
	b.WriteString(format.footer)
	return b.String(), nil
}

// Preserve jq's spelling of missing dates and versions in legacy entries.
func listText(v any) (string, bool) {
	if v == nil {
		return "null", true
	}
	s, ok := v.(string)
	return s, ok
}

func listFields(kind, name string, e map[string]any) []string {
	added, ok := listText(e["added"])
	if !ok {
		return nil
	}
	if kind == "block" {
		return []string{name, added}
	}
	version, ok := listText(e["version"])
	if !ok {
		return nil
	}
	spec := name + "@" + version
	if kind == "scripts-allow" {
		scripts := "unreviewed(fetch failed)"
		if e["scripts"] != nil {
			obj, ok := e["scripts"].(map[string]any)
			if !ok {
				return nil
			}
			scripts = strings.Join(slices.Sorted(maps.Keys(obj)), ",")
			if scripts == "" {
				scripts = "none"
			}
		}
		return []string{spec, added, scripts}
	}
	eco := "npm"
	if v := e["ecosystem"]; v != nil && v != false {
		if eco, ok = v.(string); !ok {
			return nil
		}
	}
	note := ""
	if v := e["block_override"]; v != nil && v != false {
		override, _ := v.(map[string]any)
		ids, ok := override["advisories"].([]any)
		if !ok {
			return nil
		}
		names := make([]string, len(ids))
		for i, id := range ids {
			if names[i], ok = id.(string); !ok {
				return nil
			}
		}
		note = "[BLOCK override: " + strings.Join(names, ", ") + "]"
	}
	return []string{spec, eco, added, note}
}

func packages(path string, required bool) (*json.Decoder, error) {
	f, err := openRegular(path)
	raw := []byte(`{"packages":{}}`)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if _, e := os.Lstat(path); !errors.Is(e, os.ErrNotExist) {
			return nil, os.ErrInvalid // dangling symlink or an inaccessible store
		}
		if required {
			return nil, os.ErrNotExist
		}
	} else {
		defer f.Close()
		if raw, err = io.ReadAll(f); err != nil {
			return nil, err
		}
	}
	doc, err := strictjson.ParseObject(raw)
	if err != nil || !utf8.Valid(raw) {
		return nil, os.ErrInvalid
	}
	// ParseObject already checked the complete document. Walk packages in
	// file order, decoding only one entry at a time with case-sensitive keys.
	d := json.NewDecoder(bytes.NewReader(doc["packages"]))
	d.UseNumber()
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return nil, os.ErrInvalid
	}
	return d, nil
}
