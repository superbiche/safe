package maintenance

import (
	"context"
	"errors"
	"os"

	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/sas"
)

// A manifest can declare a matching identity even if the package is
// blocked, its bytes have changed or an executable is missing. Keep the
// observation of local metadata separate from the signed archive checks.
type installedTool struct {
	SchemaVersion int                       `json:"schema_version"`
	Mode          string                    `json:"mode"`
	Authority     string                    `json:"authority"`
	KeyID         string                    `json:"key_id"`
	Snapshot      string                    `json:"snapshot_sha256"`
	Platform      string                    `json:"platform"`
	ExpiresAt     string                    `json:"expires_at"`
	HostPolicy    projectlane.ReleasePolicy `json:"host_policy"`
	Group         *sas.NPMGroup             `json:"npm_group"`
	AllMatch      bool                      `json:"all_manifests_match"`
	Bytes         string                    `json:"bytes"`
	Members       []toolMember              `json:"members"`
}

type toolMember struct {
	Name       string   `json:"name"`
	InstallAs  string   `json:"install_as"`
	OptionalOf string   `json:"npm_optional_of,omitempty"`
	Version    string   `json:"expected_version,omitempty"`
	Manifest   string   `json:"manifest"`
	Checks     string   `json:"checks"`
	LocalBlock *bool    `json:"local_block,omitempty"`
	Gaps       []string `json:"coverage_gaps"`
}

// Only the authenticated report supplies path components. The caller
// selects the installation root and an exact launcher, never an alias
// to search for independently of the signed group.
func (r Runner) installed(ctx context.Context, report sas.Report, tool, dir string) (installedTool, error) {
	var zero installedTool
	launcher := -1
	for i, c := range report.Candidates {
		if c.NPMGroup != nil && report.Snapshot.Results[i].Artifact != nil && c.Name+"@"+c.Version == tool {
			launcher = i
			break
		}
	}
	if launcher == -1 {
		return zero, errors.New("choose an exact measured npm launcher with watched companions from sas verify")
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	modules, err := os.OpenRoot(dir)
	if err != nil {
		return zero, errors.New("provide the selected installation's node_modules directory")
	}
	defer modules.Close()

	root := report.Candidates[launcher]
	out := installedTool{
		SchemaVersion: sas.Schema, Mode: report.Mode, Authority: "none",
		KeyID: report.KeyID, Snapshot: report.Digest, Platform: report.Snapshot.Platform,
		ExpiresAt: report.Snapshot.ExpiresAt, HostPolicy: report.HostPolicy,
		Group: root.NPMGroup, AllMatch: true, Bytes: "not_checked",
	}
	var keys []string
	var locations []int
	for _, i := range append([]int{launcher}, report.Snapshot.OptionalPackages()[launcher]...) {
		c := report.Candidates[i]
		key := c.NPMInstallAs
		if i == launcher {
			key = c.Name
		}
		m := toolMember{
			Name: c.Name, InstallAs: key, OptionalOf: c.NPMOptionalOf, Version: c.Version,
			Checks: c.Checks, Gaps: c.CoverageGaps,
		}
		if report.Snapshot.Results[i].Artifact == nil {
			m.Manifest = "no_archive"
			out.AllMatch = false
		} else {
			// A missing archive has no evaluated local decision.
			m.LocalBlock = &c.LocalBlock
			if i != launcher {
				keys = append(keys, key)
			}
			locations = append(locations, len(out.Members))
		}
		out.Members = append(out.Members, m)
	}
	found, err := projectlane.ToolManifests(ctx, modules, root.Name, keys)
	if err != nil {
		return zero, err
	}
	for i, position := range locations {
		m, local := &out.Members[position], found[i]
		switch {
		case i > 0 && out.Members[0].Manifest != "matches":
			m.Manifest = "unresolved"
		case local.Status != "read":
			m.Manifest = local.Status
		case local.Name != m.Name || local.Version != m.Version:
			m.Manifest = "different_release"
		default:
			m.Manifest = "matches"
		}
		out.AllMatch = out.AllMatch && m.Manifest == "matches"
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if err := report.Snapshot.Validate(r.Origin.Clock(), r.Origin.Public); err != nil {
		return zero, errors.New("observation expired or no longer valid, refresh the signed evidence")
	}
	return out, nil
}
