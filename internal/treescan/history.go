package treescan

import (
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"

	"github.com/superbiche/safe/internal/auditmachine"
	"github.com/superbiche/safe/internal/audittool"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/scanreport"
)

// Diff prints what changed between the last two kept scans of each machine. A
// machine without one is scanned first.
func Diff(h *host.Host, args []string) int {
	return start(h, func(r *run) error {
		c, err := auditmachine.ParseSetupDiff("diff", args, r.machinesFile(), "")
		if err != nil {
			return err
		}
		if err := r.checkHosts(c.Targets); err != nil {
			return err
		}
		for _, m := range c.Targets {
			if err := r.diff(m, c); err != nil {
				return err
			}
		}
		return nil
	})
}

func (r *run) diff(m auditmachine.Machine, c auditmachine.SetupDiff) error {
	compare := func() (string, error) {
		var cutoff *int64
		if c.Since != "" {
			// Read again after a first scan, which can take a while.
			epoch, err := r.since(c.Since)
			if err != nil {
				return "", fmt.Errorf("unsupported --since value: %s", c.Since)
			}
			cutoff = &epoch
		}
		return scanreport.Compare(r.data, m.Name, cutoff)
	}
	text, err := compare()
	if errors.Is(err, scanreport.ErrNoScan) {
		if _, err := r.scan(m, c.Project, auditmachine.ScanCommand{Mode: "source"}); err != nil {
			return err
		}
		text, err = compare()
	}
	switch {
	case errors.Is(err, scanreport.ErrNoScan), errors.Is(err, scanreport.ErrNoPrevious):
		if c.Since != "" {
			audittool.Warnf(r.h, "%s: no previous SBOM at or before --since %s", m.Name, c.Since)
		} else {
			audittool.Warnf(r.h, "%s: no previous SBOM to diff", m.Name)
		}
		return nil
	case err != nil:
		return fmt.Errorf("%s: cannot compare audit history: %v", m.Name, err)
	}
	_, err = io.WriteString(r.h.Stdout, text)
	return err
}

// since reads a --since value as GNU date does, after safe's short durations.
func (r *run) since(spec string) (int64, error) {
	expression, err := scanreport.SinceExpression(spec)
	if err != nil || expression == "" {
		return 0, errors.New("not a duration or a date")
	}
	out, err := r.h.Command(r.ctx, "date", "-d", expression, "+%s").Output()
	if missing := new(exec.Error); errors.As(err, &missing) {
		return 0, err
	}
	if err != nil {
		return 0, errors.New("not a duration or a date")
	}
	return strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
}

// Status prints what the auditor knows: its machines, scanners and last scan.
func Status(h *host.Host, version string) int {
	if _, err := io.WriteString(h.Stdout, StatusText(h.Roots.Config+"/audit", h.Roots.Data+"/audit", version)); err != nil {
		return 1
	}
	return 0
}

// StatusText is the text of Status, from the stores in config and data.
func StatusText(config, data, version string) string {
	machines, _ := auditmachine.Load(config + "/machines.json")
	n, local, ssh := machines.Counts()
	cache, _ := auditmachine.ReadCache(config + "/tools.json")
	names := strings.Join(cache.Names(), ", ")
	if names == "" {
		names = "none detected"
	}
	return fmt.Sprintf("safe audit %s\nconfig: %s\ndata:   %s\n\nmachines:       %d (%d local, %d ssh)\nscanners:       %s\nlast scan:      %s\n",
		version, config, data, n, local, ssh, names, scanreport.LastScan(data+"/results"))
}
