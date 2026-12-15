package runhistory

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"syscall"

	"github.com/superbiche/safe/internal/auditfiles"
	"github.com/superbiche/safe/internal/strictjson"
)

const (
	digestJSON = "host-allow-digest.json"
	digestMD   = "host-allow-digest.md"
)

// Publish also replaces yesterday's report when there are no entries.
func (r Review) Publish(ctx context.Context, dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	return auditfiles.UpdatePair(ctx, dir, digestJSON, digestMD, func(*os.Root) ([]byte, []byte, error) {
		data, err := r.JSON()
		return data, r.Markdown(), err
	})
}

// Drop updates the latest digest under the same writer lock as Publish.
// It never creates a missing directory, re-reads logs or runs a probe.
func Drop(ctx context.Context, dir, name string) (bool, error) {
	if _, err := os.Lstat(dir + "/" + digestJSON); os.IsNotExist(err) {
		return false, nil
	}
	changed := false
	err := auditfiles.UpdatePair(ctx, dir, digestJSON, digestMD, func(root *os.Root) ([]byte, []byte, error) {
		// Status can read a symlink to a regular file. We cannot replace it
		// here, so warn about stale counts instead of claiming no change.
		if info, err := root.Lstat(digestJSON); err == nil && info.Mode()&os.ModeSymlink != 0 {
			return nil, nil, os.ErrInvalid
		}
		f, err := root.OpenFile(digestJSON, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return nil, nil, nil
		}
		defer f.Close()
		if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
			return nil, nil, nil
		}
		data, err := io.ReadAll(f)
		if err != nil {
			return nil, nil, nil
		}
		next, md, err := without(data, name)
		changed = next != nil
		return next, md, err
	})
	return changed && err == nil, err
}

// Keep extension fields in the saved document and retained rows. Invalid
// or unrelated digests are left alone after a successful grant removal.
func without(data []byte, name string) ([]byte, []byte, error) {
	doc, err := strictjson.ParseObject(data)
	if err != nil {
		return nil, nil, nil
	}
	var r Review
	var rows []json.RawMessage
	if json.Unmarshal(doc["generated"], &r.Generated) != nil || r.Generated == "" || json.Unmarshal(doc["entries"], &rows) != nil {
		return nil, nil, nil
	}
	kept := make([]json.RawMessage, 0, len(rows))
	for _, raw := range rows {
		var e Entry
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil || fields["name"] == nil || fields["status"] == nil ||
			strictjson.RejectVariants(fields, "name", "version", "ecosystem", "added", "age_days", "times_used", "last_used", "never_used", "status", "audit") != nil ||
			json.Unmarshal(raw, &e) != nil || e.Name == "" {
			return nil, nil, nil
		}
		if e.Name != name {
			kept = append(kept, raw)
			r.Entries = append(r.Entries, e)
		}
	}
	if len(kept) == len(rows) || r.summarize() != nil {
		return nil, nil, nil
	}
	if doc["entries"], err = pretty(kept); err != nil {
		return nil, nil, err
	}
	if doc["summary"], err = pretty(r.Summary); err != nil {
		return nil, nil, err
	}
	next, err := pretty(doc)
	return next, r.Markdown(), err
}
