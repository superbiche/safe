package treescan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/auditmachine"
	"github.com/superbiche/safe/internal/auditremote"
	"github.com/superbiche/safe/internal/audittool"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/wrapper"
)

// Setup checks that a machine has the scanners and a current vulnerability
// database, installs them from a bundle when one is named, and ends with a
// scan. It downloads no scanner.
func Setup(h *host.Host, args []string) int {
	return start(h, func(r *run) error {
		c, err := auditmachine.ParseSetupDiff("setup", args, r.machinesFile(), r.data+"/tool-bundles/scanners.tar.gz")
		if err != nil {
			return err
		}
		if c.Create {
			return r.createBundle(c.Bundle)
		}
		if err := r.checkHosts(c.Targets); err != nil {
			return err
		}
		for _, m := range c.Targets {
			if err := r.setup(m, c); err != nil {
				return err
			}
		}
		return nil
	})
}

func (r *run) setup(m auditmachine.Machine, c auditmachine.SetupDiff) error {
	if err := r.detect(m, true); err != nil {
		if errors.Is(err, auditremote.ErrUnreachable) {
			return fmt.Errorf("%s: %w", m.Name, err)
		}
		return err
	}
	if c.Bundle != "" {
		audittool.Infof(r.h, "%s: installing scanner bundle %s", m.Name, c.Bundle)
		if err := r.installBundle(m, c.Bundle); err != nil {
			return err
		}
		if err := r.detect(m, true); err != nil {
			return err
		}
	}
	for _, again := range []bool{false, true} {
		entry, err := r.recorded(m)
		if err != nil {
			return err
		}
		g := auditmachine.SetupGuidance(m.Name, entry.Missing(auditmachine.CoreTools()), again)
		r.say(g)
		if g.Action != "continue" {
			return status(1)
		}
		if !again {
			if err := r.detect(m, true); err != nil {
				return err
			}
		}
	}
	if err := r.grypeDatabase(m); err != nil {
		return err
	}
	target := c.ValidatePath
	if target == "" {
		target = r.h.Roots.Home
		if dir, err := os.Getwd(); err == nil && m.Kind == "local" {
			target = dir
		}
	}
	_, err := r.scan(m, target, auditmachine.ScanCommand{Mode: "source"})
	return err
}

func (r *run) installBundle(m auditmachine.Machine, bundle string) error {
	if !regular(bundle) {
		return fmt.Errorf("scanner bundle not found: %s", bundle)
	}
	var installed []string
	var err error
	if m.Kind == "ssh" {
		var o *remote
		var there string
		if o, err = r.remote(m); err == nil {
			there, err = o.Put(r.ctx, bundle, "scanners.tar.gz")
		}
		if err == nil {
			err = o.ask(order{Op: "install", File: there}, &installed)
		}
	} else {
		installed, err = installScanners(r.ctx, r.tools, bundle, r.h.Roots.Bin)
	}
	if err != nil {
		return fmt.Errorf("%s: scanner bundle install failed: %v", m.Name, err)
	}
	for _, line := range installed {
		audittool.Infof(r.h, "verified %s: %s", m.Name, line)
	}
	return nil
}

// installScanners puts the three scanners of a bundle in dir and starts each
// one once. It returns a line per scanner.
func installScanners(ctx context.Context, tools *audittool.Finder, bundle, dir string) ([]string, error) {
	if err := auditmachine.InstallBundle(bundle, dir, false); err != nil {
		return nil, fmt.Errorf("cannot unpack it into %s (%v); check the archive and directory permissions", dir, err)
	}
	var installed []string
	for _, name := range auditmachine.CoreTools() {
		path := filepath.Join(dir, name)
		version := versionLine(tools.Probed(ctx, path, "--version"))
		if version == "" {
			return nil, fmt.Errorf("%s does not start on this machine", path)
		}
		installed = append(installed, fmt.Sprintf("%s (%s)", path, version))
	}
	return installed, nil
}

func (r *run) createBundle(dest string) error {
	var tools []auditmachine.BundleTool
	for _, name := range []string{"osv-scanner", "syft", "grype"} {
		path, err := r.program(name)
		if err != nil {
			return fmt.Errorf("cannot create scanner bundle: %w", err)
		}
		tools = append(tools, auditmachine.BundleTool{Name: name, Source: path, Version: versionLine(r.tools.Probed(r.ctx, path, "--version"))})
	}
	name, err := os.Hostname()
	if err != nil {
		name = "unknown"
	}
	if err := auditmachine.CreateBundle(dest, time.Now().Format(isoSeconds), name, tools); err != nil {
		return fmt.Errorf("cannot write scanner bundle: %s: %v", dest, err)
	}
	_, err = fmt.Fprintln(r.h.Stdout, dest)
	return err
}

// program returns the scanner to copy to another machine. Where mise installs
// the scanners, what a scan finds is a shim, which starts a program that would
// stay here: mise is asked which one, for the operator and from their home, so
// that a project's own configuration does not choose it.
func (r *run) program(name string) (string, error) {
	path := r.tools.Resolve(name)
	if path == "" {
		return "", fmt.Errorf("%s is not available locally", name)
	}
	mise := r.mise()
	if !isShim(path, mise) {
		return path, nil
	}
	home := r.h.Roots.Home
	why := fmt.Sprintf("no mise was found in the install directories or %s to say what it starts", r.tools.System)
	if mise != "" {
		ctx, cancel := context.WithTimeout(r.ctx, 30*time.Second)
		defer cancel()
		cmd := r.tools.Probed(ctx, mise, "which", name)
		cmd.Dir = home
		out, _, _ := output(cmd)
		if real := strings.TrimSpace(string(out)); filepath.IsAbs(real) && regular(real) && host.Executable(real) && !isShim(real, mise) {
			return real, nil
		}
		why = fmt.Sprintf("`mise which %s` names no program for it in %s", name, home)
	}
	return "", fmt.Errorf("%s is a mise shim, and %s. Install %s with mise for your user, or put its executable in %s/.local/bin and run: safe audit setup", path, why, name, home)
}

// mise is the operator's own, past the wrapper of safe. The caller's PATH does
// not name it: what it answers is copied to other machines.
func (r *run) mise() string {
	for _, dir := range append(r.tools.Dirs[:len(r.tools.Dirs):len(r.tools.Dirs)], strings.Split(r.tools.System, ":")...) {
		path := dir + "/mise"
		if !filepath.IsAbs(dir) || !regular(path) || !host.Executable(path) {
			continue
		}
		header, err := wrapper.Read(path)
		if err != nil {
			return ""
		}
		if !header.Wrapper {
			return path
		}
	}
	return ""
}

func isShim(path, mise string) bool {
	const shims = "/mise/shims/"
	real, err := filepath.EvalSymlinks(path)
	if err != nil || strings.Contains(path, shims) || strings.Contains(real, shims) || filepath.Base(real) == "mise" {
		return true
	}
	if mise == "" {
		return false
	}
	a, errA := os.Stat(path)
	b, errB := os.Stat(mise)
	return errA == nil && errB == nil && os.SameFile(a, b)
}
