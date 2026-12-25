package setup

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/auditmachine"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/releasestate"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runconfig"
	"github.com/superbiche/safe/share"
)

func (s *session) install() error {
	features, err := checkTools()
	if err != nil {
		return err
	}
	if err := s.chooseRoots(true); err != nil {
		return err
	}
	if s.opt.printRecord {
		io.WriteString(s.h.Stdout, s.roots.Text())
		return nil
	}
	// The wrappers start under a bash of the system: one that comes first on
	// PATH must not decide what the gate is.
	bash, err := host.Tool("bash")
	if err != nil {
		return err
	}
	follow, err := s.followRecord()
	if err != nil {
		return err
	}
	if features != "" {
		s.warn("missing system tools that a feature needs (safe looks for them only in %s):%s the feature refuses until the package is installed", systemDirs(), features)
	}
	r := s.roots
	if err := ensureDirs(r.Bin, r.Config, r.Completions); err != nil {
		return err
	}
	s.closeRoots(r.Config, r.Config+"/run", r.Data, r.Cache)
	if err := s.installPrograms(); err != nil {
		return err
	}
	// From here on the new release is what runs. What follows completes it, and
	// the next run completes one that stops here.
	s.info("installed the programs in %s", r.Bin)
	s.removePrevious()
	if err := s.installSkills(); err != nil {
		return err
	}
	if err := replaceFile(r.Completions+"/safe", 0o644, completionText(r.Config)); err != nil {
		return err
	}
	if err := s.seedStores(); err != nil {
		return err
	}
	var ungated []string
	if s.opt.wrappers {
		ungated = append(s.installWrappers(bash), s.installRunners()...)
		s.bindShims()
	}
	if s.opt.reviewTimer {
		s.installTimer(reviewTimer, "weekly host-allow review timer")
	}
	if s.opt.scanTimer {
		s.installTimer(scanTimer, "daily tools-scan timer")
	}
	if err := replaceFile(r.Config+"/release-follow.json", 0o600, follow); err != nil {
		return err
	}
	if err := s.checkResult(); err != nil {
		return err
	}
	for _, path := range s.left {
		s.warn("could not remove %s, which an earlier release installed", path)
	}
	if len(ungated) > 0 {
		return fail("gate wrappers could not be installed for: %s — these tools are NOT gated", strings.Join(ungated, " "))
	}
	s.info("installed safe %s", s.h.Version)
	link := ""
	if !s.opt.wrappers {
		link = "safe run link (this run linked no runners), then: "
	}
	s.info("next: put %s first in PATH, review %s/audit/machines.json, run: %ssafe audit setup, then verify with: safe status", r.Bin, r.Config, link)
	return nil
}

// installPrograms replaces the programs. The binary goes in before the names
// that lead to it, and the dispatcher's name comes last: a dispatcher that runs
// finds everything it needs.
func (s *session) installPrograms() error {
	bin := s.roots.Bin
	record := s.roots.Text()
	if len(record) > roots.MaxRecordBytes {
		return refuse("the roots these arguments name make a record of more than %d bytes, which the programs refuse to read; use shorter paths. Nothing was replaced", roots.MaxRecordBytes)
	}
	var stage staging
	defer stage.discard()
	for _, step := range []func() error{
		func() error { return stage.text(bin+"/safe-roots", 0o644, record) },
		func() error {
			return stage.text(bin+"/safe-components", 0o644, "schema=1\ncomponents="+s.components()+"\n")
		},
		func() error { return stage.text(bin+"/safe-scanner.mjs", 0o644, scannerText(bin+"/safe-audit")) },
		func() error { return stage.copy(bin+"/safe-core", 0o755, s.h.Exe) },
		func() error { return stage.link(bin+"/safe-audit", "safe-core") },
		func() error { return stage.link(bin+"/safe-run", "safe-core") },
		func() error { return stage.link(bin+"/safe", "safe-core") },
		s.ctx.Err,
	} {
		if err := step(); err != nil {
			return err
		}
	}
	return stage.commit()
}

// scannerText is the scanner that bun and mise load, for this auditor. A JSON
// string is a JavaScript one.
func scannerText(auditor string) string {
	word, _ := json.Marshal(auditor) // of a string, which cannot fail
	return strings.ReplaceAll(share.Scanner(), `"__SAFE_AUDIT_EXE__"`, string(word))
}

func completionText(config string) string {
	return strings.ReplaceAll(share.Completion(), "@CONFIG@", quoted(config))
}

// components is what this installation holds, for the gate: an auditor that is
// recorded and is not there is a fault, and one that never was is a choice.
func (s *session) components() string {
	bin := s.roots.Bin
	var before []string
	raw, _ := os.ReadFile(bin + "/safe-components") // none before the first installation
	for line := range strings.Lines(string(raw)) {
		if list, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), "components="); ok {
			before = strings.Split(list, ",")
		}
	}
	var list []string
	for _, c := range []struct {
		name string
		on   bool
	}{
		{"audit", s.opt.audit || exists(bin+"/safe-audit")}, {"run", s.opt.run || exists(bin+"/safe-run")}, {"wrappers", s.opt.wrappers},
	} {
		if c.on || slices.Contains(before, c.name) {
			list = append(list, c.name)
		}
	}
	return strings.Join(list, ",")
}

// followRecord is what "safe release follow" needs to install the next release
// the same way: the checkout, and what this run and those before it selected.
func (s *session) followRecord() (string, error) {
	checkout, err := filepath.EvalSymlinks(s.opt.checkout)
	if err != nil || !isDir(checkout) {
		return "", fail("the checkout to follow releases from does not exist: '%s'; name it with --checkout; nothing was installed", s.opt.checkout)
	}
	path := s.roots.Config + "/release-follow.json"
	var before []string
	if exists(path) {
		raw, err := jsonfile.ReadRegular(path)
		if err == nil {
			_, before, err = releasestate.Record(string(raw), true)
		}
		if err != nil {
			return "", fail("%s cannot be read, is malformed, or names an unsupported option; correct it or remove it, then rerun; nothing was installed", path)
		}
	}
	record, err := json.Marshal(struct {
		Schema   string   `json:"schema"`
		Checkout string   `json:"checkout"`
		Flags    []string `json:"install_flags"`
	}{"safe-release-follow/1", checkout, releasestate.Union(s.opt.components(), before)})
	return string(record) + "\n", err
}

// seedStores creates the stores that are missing. Those that are there are the
// operator's.
func (s *session) seedStores() error {
	r := s.roots
	if s.opt.run {
		if err := runconfig.Init(r.Config+"/run", r.Data+"/run"); err != nil {
			return fail("the stores in %s/run cannot be used: %v", r.Config, err)
		}
	}
	if s.opt.audit {
		if _, err := auditmachine.InitStores(r.Config+"/audit", r.Data+"/audit", true); err != nil {
			return fail("the stores in %s/audit cannot be used: %v", r.Config, err)
		}
	}
	for _, store := range []struct{ name, member string }{
		{"host-allow", "packages"}, {"scripts-allow", "packages"}, {"blocked", "packages"}, {"private-registries", "registries"},
	} {
		s.dropReasons(r.Config+"/run/"+store.name+".json", store.member)
	}
	return nil
}

// dropReasons removes the reason of each entry of a store. A grant carries none
// since the operator ruled that they owe themselves no justification. Nothing
// writes one now, and an old store can still hold some.
func (s *session) dropReasons(path, member string) {
	raw, err := jsonfile.ReadRegular(path)
	if err != nil || !strings.Contains(string(raw), `"reason"`) {
		return
	}
	dropped := false
	err = jsonfile.EditSnapshot(path, func(raw []byte) (any, error) {
		var store map[string]any
		if err := json.Unmarshal(raw, &store); err != nil {
			return nil, err
		}
		entries, _ := store[member].(map[string]any)
		for _, entry := range entries {
			if fields, ok := entry.(map[string]any); ok {
				if _, ok := fields["reason"]; ok {
					delete(fields, "reason")
					dropped = true
				}
			}
		}
		if !dropped {
			return nil, errors.New("nothing to drop")
		}
		return store, nil
	})
	if err == nil {
		s.info("stripped legacy grant reasons: %s", path)
	}
}

// checkResult asks the installed dispatcher what it is, and says when the lane
// that npm installs go through is on and cannot run here.
func (s *session) checkResult() error {
	s.h.Dir = s.roots.Bin
	ctx, cancel := context.WithTimeout(s.ctx, 2*time.Minute)
	defer cancel()
	// Its first line is its own, after it found its record. The others are what
	// the other programs answer.
	answer, err := s.h.Sibling(ctx, "safe", "--version").Output()
	line, _, _ := strings.Cut(string(answer), "\n")
	if line != "safe "+s.h.Version {
		return fail("the installed %s/safe does not answer as safe %s (exit %d, '%s'): this installation is not usable", s.roots.Bin, s.h.Version, host.ExitCode(err), line)
	}
	// The lane runs the npm that the operator's PATH leads to. A PATH without
	// the wrappers, such as the one of the release follower, is not theirs.
	if !s.opt.wrappers || !slices.Contains(filepath.SplitList(s.h.Caller.Get("PATH")), s.roots.Bin) {
		return nil
	}
	var doctor struct {
		Features struct {
			Lane      string `json:"npm_project_lane"`
			Readiness struct {
				State  string `json:"state"`
				Causes []any  `json:"causes"`
			} `json:"npm_project_lane_readiness"`
		} `json:"features"`
	}
	raw, err := s.h.Sibling(ctx, "safe", "doctor", "--json").Output()
	if err == nil && json.Unmarshal(raw, &doctor) == nil && doctor.Features.Lane == "on" && doctor.Features.Readiness.State == "not_ready" {
		s.warn("npm project lane is on but NOT READY for this machine (causes: %d); run 'safe doctor' to read them", len(doctor.Features.Readiness.Causes))
	}
	return nil
}
