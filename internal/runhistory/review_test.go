package runhistory

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
)

func reviewRow(name, status string) Entry {
	return Entry{Name: name, Version: "1.2.3", Ecosystem: "npm", Added: "2026-03-01", AgeDays: 12, Status: status, Audit: AuditResult{-1, "", json.RawMessage("[]")}}
}

func TestReviewUsage(t *testing.T) {
	dir := t.TempDir()
	host, gate := dir+"/exec", dir+"/gate"
	put := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	exec := `{"package":"@scope/a","timestamp":"2026-10-25T02:15:00+01:00","version":"0.1.0"}
{"package":"@scope/a","timestamp":"2026-10-25T02:30:00+02:00"}
{"package":"@scope/ab","timestamp":"2027-01-01T00:00:00Z"}
{"package":"b","timestamp":"bad"}
{"package":"c"}`
	put(host, exec)
	put(gate, "2026-10-25T01:15:00Z | npx | @scope/a@prev | GATE | tty | HOST_ALLOW_OVERRIDE | "+strings.Repeat("x", 130000)+"\n"+
		"2026-10-25T00:00:00Z | install | @scope/a | GATE | tty | RECORDED_BLOCK_OVERRIDE_TTY\n"+
		"2026-10-25T01:16:00Z | install | b@1@2 | GATE | tty | ALLOWED_VIA_FOLLOWED_GRANT\n"+
		"2027-01-01T00:00:00Z | npx | @scope/a@2 | HOST_ALLOW | tty | HOST_ALLOW_OVERRIDE\n"+
		"2027-01-01T00:00:00Z | npx | @scope/a@2 | GATE | tty | HOST_ALLOW_OVERRIDE_EXTRA\n"+
		"2027-01-01T00:00:00Z | npx | @scope/ab@2 | GATE | tty | HOST_ALLOW_OVERRIDE")
	read := func() Review {
		t.Helper()
		r, err := NewReview("2026-10-26T00:00:00Z", []Entry{
			reviewRow("@scope/a", "removable"), reviewRow("b", "keep"), reviewRow("c", "unknown"),
			reviewRow("d", "review-urgent"), reviewRow("end", "unaudited")}, host, gate)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := read()
	a, b, c := r.Entries[0], r.Entries[1], r.Entries[2]
	if a.TimesUsed != 4 || a.LastUsed == nil || *a.LastUsed != "2026-10-25T02:15:00+01:00" || b.TimesUsed != 2 || b.LastUsed == nil || *b.LastUsed != "2026-10-25T01:16:00Z" || c.TimesUsed != 1 || c.LastUsed != nil || c.NeverUsed {
		t.Fatalf("joined: %+v", r)
	}
	if r.Summary != (Summary{5, 1, 1, 1, 1, 1, 2}) {
		t.Fatalf("%+v", r.Summary)
	}
	data, err := r.JSON()
	if err != nil || !bytes.Contains(data, []byte(`"last_used": null`)) || !bytes.Contains(data, []byte(`"warn_causes": []`)) {
		t.Fatalf("%v %s", err, data)
	}
	for _, body := range []string{r.Human(), string(r.Markdown())} {
		if !strings.Contains(body, "URGENT") || !strings.Contains(body, "unknown") || !strings.Contains(body, "safe run host-allow remove @scope/a") || strings.Index(body, "URGENT") > strings.Index(body, "safe run host-allow remove") {
			t.Fatal(body)
		}
	}
	put(host, exec+"\n{")
	if got := read(); got.Entries[0].TimesUsed != 2 || got.Entries[2].TimesUsed != 0 || *got.Entries[0].LastUsed != "2026-10-25T01:15:00Z" {
		t.Fatal("partial JSON stream counted")
	}
	for _, p := range []string{host, gate} {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(p, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if got := read().Summary.NeverUsed; got != 5 {
		t.Fatal(got)
	}
}

func TestReviewDigest(t *testing.T) {
	dir := t.TempDir() + "/digest"
	ctx := t.Context()
	if changed, err := Drop(ctx, dir, "name"); changed || err != nil {
		t.Fatal(changed, err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("seed on missing drop")
	}
	r, err := NewReview("2026-01-01T00:00:00Z", []Entry{reviewRow("x", "removable"), reviewRow("y", "review-urgent")}, dir+"/absent", dir+"/missing")
	if err != nil {
		t.Fatal(err)
	}
	if err = r.Publish(ctx, dir); err != nil {
		t.Fatal(err)
	}
	read := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(dir + "/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	before := read(digestJSON)
	path := dir + "/" + digestJSON
	if err := os.Rename(path, path+".saved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(digestJSON+".saved", path); err != nil {
		t.Fatal(err)
	}
	if changed, err := Drop(ctx, dir, "x"); changed || err == nil || read(digestJSON) != before {
		t.Fatal("did not report stale symlinked digest")
	}
	if err := os.Rename(path+".saved", path); err != nil {
		t.Fatal(err)
	}
	if data, _ := r.JSON(); before != string(data) || read(digestMD) != string(r.Markdown()) {
		t.Fatal("digest differs from report")
	}
	if changed, err := Drop(ctx, dir, "other"); changed || err != nil || read(digestJSON) != before {
		t.Fatal("unrelated removal")
	}
	if changed, err := Drop(ctx, dir, "x"); !changed || err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(digest(dir+"/"+digestJSON), "0 removable, 1 review-urgent") || strings.Contains(read(digestMD), "x@") || !strings.Contains(read(digestMD), "y@") {
		t.Fatal("stale after drop")
	}
	empty, err := NewReview(r.Generated, nil, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err = empty.Publish(ctx, dir); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read(digestJSON), `"entries": []`) || !strings.Contains(read(digestMD), "0 entries") {
		t.Fatal("stale after empty")
	}
	for _, bad := range []string{"{", "{}", `{"entries":"bad"}`, before + before, strings.Replace(before, `"name": "x"`, `"name":"x","name":"y"`, 1)} {
		if err := os.WriteFile(dir+"/"+digestJSON, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if changed, err := Drop(ctx, dir, "x"); changed || err != nil || read(digestJSON) != bad {
			t.Fatal("changed malformed digest")
		}
	}
	extended := strings.Replace(before, `"name": "y"`, `"name":"y","extra":42`, 1)
	if err := os.WriteFile(dir+"/"+digestJSON, []byte(extended), 0600); err != nil {
		t.Fatal(err)
	}
	if changed, err := Drop(ctx, dir, "x"); !changed || err != nil || !strings.Contains(read(digestJSON), `"extra": 42`) {
		t.Fatal("lost extra field")
	}
}

func TestReviewConcurrentDrops(t *testing.T) {
	dir := t.TempDir()
	var entries []Entry
	for i := range 10 {
		entries = append(entries, reviewRow(fmt.Sprint(i), "removable"))
	}
	r, err := NewReview("2026-05-01T01:00:00Z", entries, dir+"/log", dir+"/audit")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Publish(t.Context(), dir); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for _, e := range entries {
		wg.Go(func() {
			if changed, err := Drop(t.Context(), dir, e.Name); err != nil || !changed {
				t.Errorf("%s: %v %v", e.Name, changed, err)
			}
		})
	}
	wg.Wait()
	for _, file := range []string{digestJSON, digestMD} {
		data, err := os.ReadFile(dir + "/" + file)
		if err != nil || bytes.Contains(data, []byte("1.2.3")) {
			t.Fatal("lost a removal", err)
		}
	}
}
