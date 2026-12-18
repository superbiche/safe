package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/runstore"
)

// A dangling symlink is a broken store, not an empty one.
func exportSnapshot(path string) ([]byte, error) {
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return []byte(`{"packages":{}}`), nil
	}
	return jsonfile.ReadRegular(path)
}

// Match host_export_closure_keys. Only an explicit boolean false in a
// single configuration object disables closure export.
func exportLaneEnabled(path string) bool {
	raw, err := jsonfile.ReadRegular(path)
	var cfg, install map[string]json.RawMessage
	return err != nil || json.Unmarshal(raw, &cfg) != nil || json.Unmarshal(cfg["install"], &install) != nil || string(install["project_lane"]) != "false"
}

func nativeHostExport(dir string, out, stderr io.Writer) int {
	host, err := exportSnapshot(dir + "/host-allow.json")
	if err != nil {
		fmt.Fprintln(stderr, runError+"host-allow file is malformed or unreadable: "+dir+"/host-allow.json")
		return 1
	}
	path := dir + "/install-known.json"
	known, err := exportSnapshot(path)
	if err != nil {
		fmt.Fprintln(stderr, runError+"install-known file is malformed or unreadable: "+path)
		return 1
	}
	body, skips, err := runstore.LocalHostExport(time.Now().Format(time.DateOnly), host, known, exportLaneEnabled(dir+"/config.json"))
	if err == runstore.ErrClosureShape {
		fmt.Fprintln(stderr, runError+err.Error()+"; check "+path)
		return 1
	}
	if err != nil {
		fmt.Fprintln(stderr, runError+"cannot build host-allow export; check for malformed host-allow.json or install-known.json")
		return 1
	}
	const warn = "\033[33msafe run:\033[0m WARN export: "
	for _, key := range skips.Keys {
		fmt.Fprintf(stderr, warn+"skipped closure confirmation '%s' (not what record-installed writes: fix or remove it in %s)\n", laneredact.Redact([]byte(key)), path)
	}
	if skips.Hidden > 0 {
		fmt.Fprintf(stderr, warn+"skipped %d closure confirmation(s) whose store key is not an npm:<name>@<version> key (not printed; fix or remove them in %s)\n", skips.Hidden, path)
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, body, "", "  ") != nil {
		return 1
	}
	pretty.WriteByte('\n')
	if _, err := pretty.WriteTo(out); err != nil {
		return 1
	}
	return 0
}
