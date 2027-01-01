package maintenance

import (
	"regexp"
	"strings"

	"github.com/superbiche/safe/internal/cidelta"
)

// For a self-hosted Renovate lookup only. Keep the bot's own age, grouping,
// eligibility, and execution policies. Never persist this in a repository.
// A lockfile-only request must not be turned into a new root dependency.
type renovateLookup struct {
	DryRun       string       `json:"dryRun"`
	PackageRules []lookupRule `json:"packageRules"`
}

type lookupRule struct {
	MatchManagers     []string `json:"matchManagers"`
	MatchFileNames    []string `json:"matchFileNames"`
	MatchPackageNames []string `json:"matchPackageNames"`
	MatchCurrentValue string   `json:"matchCurrentValue"`
	AllowedVersions   string   `json:"allowedVersions"`
}

// Only exact pins need a new manifest value. Both the current value and
// the selected version came through the stable numeric grammar. Composer
// may normalize a leading v during lookup. The actual lock still needs
// the exact signed tag and source at recheck.
func lookupRules(eco string, requests []resolutionRequest) *renovateLookup {
	out := &renovateLookup{DryRun: "lookup"}
	manifest := "package.json"
	if eco == cidelta.EcosystemComposer {
		manifest = "composer.json"
	}
	for _, request := range requests {
		for _, edit := range request.Edits {
			version := regexp.QuoteMeta(request.To)
			if eco == cidelta.EcosystemComposer {
				version = "v?" + strings.TrimPrefix(version, "v")
			}
			out.PackageRules = append(out.PackageRules, lookupRule{
				MatchManagers: []string{eco}, MatchFileNames: []string{manifest}, MatchPackageNames: []string{request.Name},
				MatchCurrentValue: "/^" + regexp.QuoteMeta(edit.From) + "$/", AllowedVersions: "/^" + version + "$/",
			})
		}
	}
	if len(out.PackageRules) == 0 {
		return nil
	}
	return out
}
