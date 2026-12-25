package runconfig

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/superbiche/safe/internal/jsonfile"
)

// SystemOps changes a runner in a directory this user may not write: the
// caller runs each change through sudo there. Each is one rename, one symbolic
// link that replaces the path, or one removal.
type SystemOps interface {
	Move(from, to string) error
	Link(target, path string) error
	Remove(path string) error
}

// systemDir accepts a directory that needs privileges; any other problem
// with it still refuses.
func systemDir(path string) error {
	if err := checkDir(path); err != nil && !errors.Is(err, ErrSystemDir) {
		return err
	}
	return nil
}

// SystemLinks is ChangeLinks for runners in system directories. It holds the
// same lock, plans under it, and undoes its completed moves when one fails.
func SystemLinks(ctx context.Context, file, bin, path, verb string, ops SystemOps, stderr io.Writer) error {
	return jsonfile.WithRegularLock(file, func() error {
		raw, cfg, err := readLinkConfig(file)
		if err != nil {
			return err
		}
		target := bin + "/safe-run"
		if verb == "unlink" {
			return systemRestores(ctx, file, raw, cfg, target, ops, stderr)
		}
		if verb != "link" && verb != "link-force" {
			return os.ErrInvalid
		}
		if !executable(target) {
			return fmt.Errorf("safe run compatibility binary not installed at %s. Run install.sh first.", target)
		}
		var notes strings.Builder
		changes, err := cfg.prepareLinks(path, target, verb == "link-force", &notes, systemDir)
		io.WriteString(stderr, notes.String())
		if err != nil {
			return err
		}
		var undo []func() error
		var replaced []string
		var tx linkTransaction
		committed := false
		defer func() {
			if committed {
				return
			}
			fmt.Fprintln(stderr, linkWarn+"interrupted/failed during link; rolling back")
			for i := len(undo) - 1; i >= 0; i-- {
				if err := undo[i](); err != nil {
					fmt.Fprintln(stderr, linkWarn+"runner rollback incomplete:", err)
				}
			}
		}()
		defer tx.finish(io.Discard)
		for _, r := range changes {
			if err := ctx.Err(); err != nil {
				return err
			}
			backup := r.Path + ".original"
			if r.Preserve {
				if !executable(backup) {
					return fmt.Errorf("%s: backup changed: %s", r.Name, backup)
				}
				fmt.Fprintf(stderr, linkWarn+"%s: --force: overwriting current binary at %s; backup %s preserved\n", r.Name, r.Path, backup)
				// The displaced file stays until the change commits.
				backup = r.Path + ".safe-replaced"
				replaced = append(replaced, backup)
			}
			if _, err := os.Lstat(backup); !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("%s: unexpected file: %s", r.Name, backup)
			}
			if !r.Preserve {
				fmt.Fprintf(stderr, linkInfo+"%s: backing up %s -> %s\n", r.Name, r.Path, backup)
			}
			if err := ops.Move(r.Path, backup); err != nil {
				return err
			}
			path := r.Path
			undo = append(undo, func() error {
				if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
					return ops.Move(backup, path)
				}
				return nil
			})
			if err := ops.Link(target, r.Path); err != nil {
				return err
			}
			undo = append(undo, func() error {
				if pointsTo(path, target) {
					return ops.Remove(path)
				}
				return nil
			})
			fmt.Fprintf(stderr, linkInfo+"%s: linked %s -> safe run\n", r.Name, r.Path)
		}
		if err := tx.aliases(ctx, bin); err != nil {
			return err
		}
		if len(changes) > 0 {
			if err := jsonfile.ReplaceValue(file, raw, cfg); err != nil {
				return err
			}
		}
		tx.committed, committed = true, true
		for _, path := range replaced {
			if err := ops.Remove(path); err != nil {
				fmt.Fprintln(stderr, linkWarn+"cannot remove the replaced runner", path)
			}
		}
		fmt.Fprintln(stderr, linkInfo+"link complete. Run: safe run status")
		fmt.Fprintln(stderr, linkInfo+"note: pipx was intentionally not linked. Use 'safe-pipx-run' for sandboxed pipx execution.")
		return nil
	})
}

// systemRestores keeps each completed restore and its cleared setting, as
// restoreRunners does.
func systemRestores(ctx context.Context, file string, raw []byte, cfg Config, target string, ops SystemOps, stderr io.Writer) error {
	changes, err := cfg.prepareRestores(target, stderr, systemDir)
	if err != nil {
		return err
	}
	for _, r := range changes {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := cfg.editRunner("clear", r.Name, ""); err != nil {
			return err
		}
		next, err := jsonfile.Encode(cfg)
		if err != nil {
			return err
		}
		backup := r.Path + ".original"
		if info, err := os.Stat(backup); err != nil || !info.Mode().IsRegular() || !pointsTo(r.Path, target) {
			return fmt.Errorf("%s: runner or backup changed: %s", r.Name, r.Path)
		}
		if err := ops.Move(backup, r.Path); err != nil {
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
