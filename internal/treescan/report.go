package treescan

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/auditfiles"
	"github.com/superbiche/safe/internal/kev"
	"github.com/superbiche/safe/internal/scanreport"
)

// publish builds the report of a scan, writes it and prints its summary.
//
// A scan the operator runs is kept as the machine's report of the day, beside
// its inventory. A caller that names its own file gets the report there and
// nowhere else: the report of the day would otherwise be the one of the last
// project a gate or a script looked at.
func (r *run) publish(ev *evidence, j job) (report scanreport.Report, snapshot []byte, err error) {
	failed := func(err error) (scanreport.Report, []byte, error) {
		return scanreport.Report{}, nil, fmt.Errorf("cannot assemble the scan result document (%v); this scan produced no verdict", err)
	}
	at := time.Now()
	day := at.Format(time.DateOnly)
	meta := scanreport.Metadata{
		Machine: j.machine, Date: day, Timestamp: at.Format(isoSeconds),
		Target: j.target, Project: j.project, Strategy: j.strategy, ScanMode: j.mode,
	}
	catalog, _ := kev.Store{Dir: r.data + "/ioc/catalogs"}.Read(at)
	in := scanreport.Artifacts{
		SBOM: ev.SBOM, OSV: ev.OSV, Grype: ev.Grype, Audits: ev.Audits, Source: ev.Source,
		KEV: catalog, HasNPMLock: ev.NPMLock, Lockfiles: ev.Lockfiles, PrivateOmitted: j.private.omitted, NotEntered: ev.NotEntered,
	}
	if omitted := j.private.omitted["npm"]; j.options.FilterPrivate || j.private.names["npm"] != nil {
		in.Private = &scanreport.PrivateFilter{Filtered: omitted > 0, Omitted: omitted}
	}
	display := j.options.Result
	if display == "" {
		display = filepath.Join(r.data, "results", j.machine, day+scanreport.ReportSuffix)
		meta.SBOM = filepath.Join(r.data, "sbom", j.machine, day+scanreport.SBOMSuffix)
		for _, path := range []string{display, meta.SBOM} {
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				return failed(err)
			}
		}
		if in.Previous, err = previous(display, meta.SBOM); err != nil {
			return failed(err)
		}
	}
	if report, err = scanreport.Build(meta, in); err != nil {
		return failed(err)
	}
	if strings.HasPrefix(display, r.h.Scratch()+"/") {
		// The file of a gate, which removes it when it has read it.
		display = ""
	}
	summary, err := report.Render(display)
	if err != nil {
		return failed(err)
	}
	var text strings.Builder
	encoder := json.NewEncoder(&text)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(report); err != nil {
		return failed(err)
	}
	snapshot = []byte(text.String())
	if j.options.Result != "" {
		err = r.deliver(snapshot, j.options.Result)
	} else {
		err = r.keep(ev.SBOM, meta.SBOM, snapshot, display)
	}
	if err != nil {
		return report, nil, err
	}
	if _, err := io.WriteString(r.h.Stdout, summary); err != nil {
		return report, nil, fmt.Errorf("cannot print the scan summary: %v", err)
	}
	return report, snapshot, nil
}

// previous reads the last report of another day with its inventory. The two
// are kept apart, and the comparison needs both.
func previous(report, sbom string) (*scanreport.Previous, error) {
	old, err := scanreport.Prior(report, scanreport.ReportSuffix)
	if err != nil {
		return nil, err
	}
	inventory, err := scanreport.Prior(sbom, scanreport.SBOMSuffix)
	if err != nil || old == "" || inventory == "" {
		return nil, err
	}
	p := &scanreport.Previous{FallbackDate: strings.TrimSuffix(filepath.Base(old), scanreport.ReportSuffix)}
	if p.Result, err = os.ReadFile(old); err != nil {
		return nil, err
	}
	p.SBOM, err = os.ReadFile(inventory)
	return p, err
}

func (r *run) keep(sbom []byte, sbomPath string, report []byte, reportPath string) error {
	dir, err := r.scratch("publish.")
	if err != nil {
		return err
	}
	docs := []auditfiles.Document{{Source: dir + "/sbom", Destination: sbomPath}, {Source: dir + "/report", Destination: reportPath}}
	for i, raw := range [][]byte{sbom, report} {
		if err := os.WriteFile(docs[i].Source, raw, 0o600); err != nil {
			return err
		}
	}
	failed, err := auditfiles.Publish(r.ctx, docs)
	if err != nil {
		what := "the SBOM"
		if failed == 1 {
			what = "the scan result"
		}
		return fmt.Errorf("cannot publish %s to %s", what, docs[failed].Destination)
	}
	return nil
}

func (r *run) deliver(report []byte, path string) error {
	dir, err := r.scratch("publish.")
	if err == nil {
		err = os.WriteFile(dir+"/report", report, 0o600)
	}
	if err == nil {
		_, err = auditfiles.Publish(r.ctx, []auditfiles.Document{{Source: dir + "/report", Destination: path}})
	}
	if err != nil {
		return fmt.Errorf("cannot write scan result to %s", path)
	}
	return nil
}
