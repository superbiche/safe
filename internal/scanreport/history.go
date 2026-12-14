package scanreport

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
)

const (
	SBOMSuffix   = "-sbom.cdx.json"
	ReportSuffix = "-scan.json"
)

// Prior excludes today's destination literally, even if a directory
// name contains globs. Reports and SBOMs have independent daily histories.
func Prior(path, suffix string) (string, error) {
	_, previous, err := daily(filepath.Dir(path), suffix, filepath.Clean(path), nil)
	return previous, err
}

// Pair chooses both inventories from the same directory listing. The
// cutoff filters predecessors by whole-second mtime, never the latest.
func Pair(dir string, cutoff *int64) (string, string, error) {
	return daily(dir, SBOMSuffix, "", cutoff)
}

func daily(dir, suffix, current string, cutoff *int64) (string, string, error) {
	// ReadDir returns bytewise filename order, just like LC_ALL=C sort.
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return current, "", nil
	}
	if err != nil {
		return "", "", err
	}
	for i := len(entries) - 1; i >= 0; i-- {
		entry := entries[i]
		if !strings.HasSuffix(entry.Name(), suffix) || !entry.Type().IsRegular() {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		if path == current {
			continue
		}
		info, err := entry.Info()
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return "", "", err
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if current == "" {
			current = path
		} else if cutoff == nil || info.ModTime().Unix() <= *cutoff {
			return current, path, nil
		}
	}
	return current, "", nil
}

var dayPrefix = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}`)

// LastScan is a best-effort status display across all machines. Unlike
// daily comparisons it orders by modification time, breaking ties by path.
func LastScan(results string) string {
	var latest string
	var stamp time.Time
	_ = filepath.WalkDir(results, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() || !strings.HasSuffix(d.Name(), ".json") {
			return nil
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() {
			return nil
		}
		if latest == "" || info.ModTime().After(stamp) || (info.ModTime().Equal(stamp) && path > latest) {
			latest, stamp = path, info.ModTime()
		}
		return nil
	})
	if latest == "" {
		return "none"
	}
	name := filepath.Base(latest)
	if day := dayPrefix.FindString(name); day != "" {
		name = day
	}
	return name + " (" + filepath.Base(filepath.Dir(latest)) + ")"
}

// Snapshot holds a daily inventory and, when available, its same-day report.
type Snapshot struct {
	Path         string
	SBOM, Report []byte
}

// Preserve the distinction between an absent version (unknown, never a
// predecessor) and a version explicitly recorded as an empty string.
type diffInventory struct {
	Components []struct {
		Name    string
		Version *string
	}
}

func (inv diffInventory) keys() []string {
	keys := make([]string, 0, len(inv.Components))
	for _, c := range inv.Components {
		keys = append(keys, c.Name+"@"+diffVersion(c.Version))
	}
	return keys
}

func diffVersion(v *string) string {
	if v == nil {
		return "unknown"
	}
	return *v
}

func changes(prev, cur diffInventory) []string {
	versions := map[string]map[string]bool{}
	for _, c := range prev.Components {
		if c.Version != nil {
			if versions[c.Name] == nil {
				versions[c.Name] = map[string]bool{}
			}
			versions[c.Name][*c.Version] = true
		}
	}
	changed := map[string]bool{}
	for _, c := range cur.Components {
		next := diffVersion(c.Version)
		for v := range versions[c.Name] {
			if v != next {
				changed[c.Name+": "+v+" -> "+next] = true
			}
		}
	}
	return sortedKeys(changed)
}

func sortedKeys(set map[string]bool) []string {
	var keys []string
	for k := range set {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func newIDs(prev, cur []byte) ([]string, error) {
	if prev == nil || cur == nil {
		return nil, nil
	}
	type result struct {
		CVE struct{ Findings []struct{ ID string } } `json:"cve_scan"`
	}
	var old, now result
	if err := decode(prev, &old); err != nil {
		return nil, err
	}
	if err := decode(cur, &now); err != nil {
		return nil, err
	}
	ids := map[string]bool{}
	for _, f := range now.CVE.Findings {
		ids[f.ID] = true
	}
	for _, f := range old.CVE.Findings {
		delete(ids, f.ID)
	}
	return sortedKeys(ids), nil
}

// The optional JSON stream is all-or-nothing. Preserve the old jq
// strptime/mktime comparison, which treats the recorded clock as UTC.
func hostChanges(raw []byte, cutoff int64) []string {
	var lines []string
	dec := json.NewDecoder(bytes.NewReader(raw))
	for {
		var row struct{ Timestamp, Runner, Package, Version string }
		err := dec.Decode(&row)
		if err == io.EOF {
			return lines
		}
		if err != nil {
			return nil
		}
		if row.Timestamp == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, row.Timestamp)
		if err != nil {
			t, err = time.Parse("2006-01-02T15:04:05-0700", row.Timestamp)
			if err != nil {
				return nil
			}
		}
		_, offset := t.Zone()
		if t.Unix()+int64(offset) >= cutoff {
			lines = append(lines, row.Timestamp+" "+row.Runner+" "+row.Package+"@"+row.Version)
		}
	}
}

// Keep spaces (including those around an empty version) intact.
func displayRune(r rune) rune {
	if unicode.IsControl(r) {
		return ' '
	}
	return r
}

// Diff renders only after both inventories and any paired results decode.
func Diff(machine string, prev, cur Snapshot, log []byte, cutoff int64) (string, error) {
	var old, now diffInventory
	if err := decode(prev.SBOM, &old); err != nil {
		return "", err
	}
	if err := decode(cur.SBOM, &now); err != nil {
		return "", err
	}
	ids, err := newIDs(prev.Report, cur.Report)
	if err != nil {
		return "", err
	}
	before, after := old.keys(), now.keys()
	var out strings.Builder
	fmt.Fprintf(&out, "=== SAFE-AUDIT DIFF - %s ===\nCurrent:  %s\nPrevious: %s\n", machine, cur.Path, prev.Path)
	fmt.Fprintf(&out, "Added:    %d\nRemoved:  %d\n", difference(after, before), difference(before, after))
	write := func(lines []string) {
		for _, line := range lines {
			fmt.Fprintf(&out, "  - %s\n", strings.Map(displayRune, line))
		}
	}
	changed := changes(old, now)
	fmt.Fprintf(&out, "Changed:  %d\n", len(changed))
	write(changed)
	fmt.Fprintf(&out, "New CVEs: %d\n", len(ids))
	write(ids)
	if lines := hostChanges(log, cutoff); len(lines) > 0 {
		out.WriteString("Host-allow installs since previous snapshot:\n")
		write(lines)
	}
	out.WriteByte('\n')
	return out.String(), nil
}
