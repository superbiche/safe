package runconfig

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/superbiche/safe/internal/jsonfile"
)

type linkTransaction struct {
	committed bool
	edits     []linkEdit
}

type linkEdit struct {
	path, saved, stage string
	installed          os.FileInfo
}

// Never replace a racing backup or follow a runner symlink. A link to the
// symlink itself also preserves its original relative target and metadata.
func moveExclusive(from, to string) error {
	if err := os.Link(from, to); err != nil {
		return err
	}
	if err := os.Remove(from); err != nil {
		return errors.Join(err, os.Remove(to))
	}
	return nil
}

// Keep even the file displaced by --force and each convenience alias until
// the single config rename commits. Stage beside the entry, on its filesystem.
func (tx *linkTransaction) link(path, backup, target string) error {
	edit := linkEdit{path: path}
	info, err := os.Lstat(path)
	switch {
	case err == nil:
		if !info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
			return fmt.Errorf("cannot replace %s", path)
		}
		if backup != "" {
			if err := moveExclusive(path, backup); err != nil {
				return err
			}
			edit.saved = backup
		} else {
			parent, _ := filepath.Split(path)
			edit.stage, err = os.MkdirTemp(parent, ".safe-link.*")
			if err != nil {
				return err
			}
			edit.saved = edit.stage + "/previous"
			if err := os.Rename(path, edit.saved); err != nil {
				return errors.Join(err, os.Remove(edit.stage))
			}
		}
	case backup != "" || !errors.Is(err, os.ErrNotExist):
		return err
	}
	tx.edits = append(tx.edits, edit)
	if err := os.Symlink(target, path); err != nil {
		return err
	}
	tx.edits[len(tx.edits)-1].installed, err = os.Lstat(path)
	return err
}

func (e linkEdit) finish(commit bool) error {
	if !commit {
		if e.installed != nil {
			current, err := os.Lstat(e.path)
			if err == nil {
				if !os.SameFile(current, e.installed) {
					return fmt.Errorf("changed path %s, inspect %s", e.path, e.saved)
				}
				if err := os.Remove(e.path); err != nil {
					return err
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		if e.saved != "" {
			if err := moveExclusive(e.saved, e.path); err != nil {
				return err
			}
		}
	} else if e.stage != "" {
		if err := os.Remove(e.saved); err != nil {
			return err
		}
	}
	if e.stage != "" {
		return os.Remove(e.stage)
	}
	return nil
}

func (tx *linkTransaction) finish(stderr io.Writer) {
	if !tx.committed {
		fmt.Fprintln(stderr, linkWarn+"interrupted/failed during link; rolling back")
	}
	for i := len(tx.edits) - 1; i >= 0; i-- {
		if err := tx.edits[i].finish(tx.committed); err != nil {
			fmt.Fprintln(stderr, linkWarn+"runner cleanup incomplete; inspect", tx.edits[i].path, tx.edits[i].saved, err)
		}
	}
}

// LinkAliases runs as the last step under the shell's configuration lock.
// All four alias names are fixed and belong to the recorded bin directory.
func LinkAliases(ctx context.Context, bin string, stderr io.Writer) error {
	if !filepath.IsAbs(bin) || !executable(bin+"/safe-run") {
		return os.ErrInvalid
	}
	var tx linkTransaction
	defer tx.finish(stderr)
	if err := tx.aliases(ctx, bin); err != nil {
		return err
	}
	tx.committed = true
	return nil
}

func (tx *linkTransaction) aliases(ctx context.Context, bin string) error {
	target := bin + "/safe-run"
	for _, name := range []string{"safe-npx", "safe-bunx", "safe-uvx", "safe-pipx-run"} {
		if err := ctx.Err(); err != nil {
			return err
		}
		path := bin + "/" + name
		if !pointsTo(path, target) {
			if err := tx.link(path, "", target); err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}

// Check for system directories before the first restore.
func (cfg Config) prepareRestores(target string, stderr io.Writer, directory func(string) error) ([]LinkTarget, error) {
	var changes []LinkTarget
	for _, name := range linkNames {
		backup, err := cfg.Setting(name)
		if err != nil {
			return nil, err
		}
		if backup == "" {
			continue
		}
		info, err := os.Stat(backup)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || !strings.HasSuffix(backup, "/"+name+".original") {
			return nil, fmt.Errorf("invalid %s backup: %s", name, backup)
		}
		path, err := absoluteRunner(strings.TrimSuffix(backup, ".original"))
		if err != nil {
			return nil, err
		}
		if !pointsTo(path, target) {
			fmt.Fprintf(stderr, linkWarn+"%s: %s is not a safe run symlink; skipping restore\n", name, path)
			continue
		}
		if err := directory(path); err != nil {
			return nil, err
		}
		changes = append(changes, LinkTarget{Name: name, Path: path})
	}
	return changes, nil
}

// Recheck each destination immediately before its move. A later error
// keeps completed restores and their cleared settings.
func restoreRunners(ctx context.Context, file string, raw []byte, cfg Config, target string, stderr io.Writer) error {
	var notes strings.Builder
	changes, err := cfg.prepareRestores(target, &notes, checkDir)
	// On handoff the locked system plan reports its own skipped runners.
	if !errors.Is(err, ErrSystemDir) {
		io.WriteString(stderr, notes.String())
	}
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, r := range changes {
		if err := cfg.editRunner("clear", r.Name, ""); err != nil {
			return err
		}
		next, err := jsonfile.Encode(cfg)
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		backup := r.Path + ".original"
		if !pointsTo(r.Path, target) {
			return fmt.Errorf("runner changed: %s", r.Path)
		}
		if err := os.Rename(backup, r.Path); err != nil {
			return err
		}
		if err := jsonfile.ReplaceSnapshot(file, raw, next); err != nil {
			return fmt.Errorf("restored %s but cannot update %s; inspect the saved path: %w", r.Path, file, err)
		}
		raw = next
		fmt.Fprintf(stderr, linkInfo+"%s: restored %s\n", r.Name, r.Path)
	}
	fmt.Fprintln(stderr, linkInfo+"unlink complete")
	return nil
}
