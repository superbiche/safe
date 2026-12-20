package runprobe

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/strictjson"
)

// Match safe_run_scanner's first string in cache order. Only an absolute
// executable can take precedence over the fixed operator install directories.
func scannerPaths(r roots.Roots) (string, string) {
	found := map[string]string{}
	raw, err := jsonfile.ReadRegular(r.Config + "/audit/tools.json")
	if err == nil && strictjson.ExactDocument(raw) == nil {
		d := json.NewDecoder(bytes.NewReader(raw))
		if t, _ := d.Token(); t == json.Delim('{') {
			for d.More() {
				_, _ = d.Token()
				var row map[string]json.RawMessage
				if d.Decode(&row) != nil {
					continue
				}
				for _, name := range []string{"syft", "grype"} {
					if _, seen := found[name]; seen {
						continue
					}
					var path string
					if json.Unmarshal(row[name], &path) == nil && string(row[name]) != "null" {
						found[name] = path
					}
				}
			}
		}
	}
	resolve := func(name string) string {
		if path := found[name]; filepath.IsAbs(path) && executable(path) {
			return path
		}
		for _, dir := range []string{"/.local/bin", "/.npm-global/bin", "/go/bin", "/.cargo/bin", "/.local/share/mise/shims"} {
			if path := r.Home + dir + "/" + name; executable(path) {
				return path
			}
		}
		return ""
	}
	return resolve("syft"), resolve("grype")
}

// Require a complete reading before recording zero. An unavailable scan
// is a gap in the post-run report and never changes the package exit code.
func criticalMatches(raw []byte) (int, bool) {
	doc, err := strictjson.ParseObject(raw)
	var matches []map[string]json.RawMessage
	if err != nil || json.Unmarshal(doc["matches"], &matches) != nil || matches == nil {
		return 0, false
	}
	n := 0
	for _, m := range matches {
		var v map[string]json.RawMessage
		var severity string
		if json.Unmarshal(m["vulnerability"], &v) != nil || json.Unmarshal(v["severity"], &severity) != nil || severity == "" {
			return 0, false
		}
		if strings.EqualFold(severity, "critical") {
			n++
		}
	}
	return n, true
}

func ScanContainer(ctx context.Context, r roots.Roots, env []string, id string, stderr io.Writer) string {
	syft, grype := scannerPaths(r)
	if syft == "" {
		return "skipped"
	}
	f, err := os.CreateTemp(r.Cache+"/tmp", "sandbox-*.cdx.json")
	if err != nil {
		return "skipped"
	}
	defer os.Remove(f.Name())
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	inventory := Command(ctx, r, syft, "podman:"+id, "-o", "cyclonedx-json")
	inventory.Env, inventory.Stdout = env, f
	err = inventory.Run()
	if f.Close() != nil || err != nil || grype == "" {
		return "skipped"
	}
	info, err := os.Stat(f.Name())
	if err != nil || info.Size() == 0 {
		return "skipped"
	}
	source := "sbom:" + f.Name()
	scan := Command(ctx, r, grype, source, "-o", "json", "-q")
	scan.Env = env
	raw, err := scan.Output()
	if err != nil {
		return "skipped"
	}
	count, ok := criticalMatches(raw)
	if !ok {
		return "skipped"
	}
	if count == 0 {
		return "0"
	}
	fmt.Fprintln(stderr, "\033[33msafe run:\033[0m post-sandbox audit found critical CVEs in container:")
	report := Command(ctx, r, grype, source, "--fail-on", "critical", "-q")
	report.Env, report.Stdout, report.Stderr = env, stderr, stderr
	// A critical finding makes this display command return nonzero.
	_ = report.Run()
	return fmt.Sprintf("%d:critical", count)
}
