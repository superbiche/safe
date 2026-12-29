package gate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/releases"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/seam"
	"github.com/superbiche/safe/internal/strictjson"
)

// latestTimeout bounds registry metadata lookups performed to translate
// explicit `@latest` arguments on ordinary/global gates.
const latestTimeout = 45 * time.Second

// LatestRequest describes one explicit `@latest` (or `:latest`) target on an
// ordinary or global command that may be translated to the newest exact
// version outside install.cooldown_days.
type LatestRequest struct {
	Ecosystem string // "npm", "python", "rust"/"cargo", "go", "php"/"composer"
	Name      string // package or module name (without @latest)
	OrigSpec  string // caller's original token for diagnostics
	Command   string // operator hint prefix (e.g. "npm install -g", "go install", "mise use")
	PinSep    string // separator for exact pin in hint (e.g. "@", "==", ":")
	PinPrefix string // optional prefix before name in hint (e.g. "npm:" for mise)
}

func (req LatestRequest) pin(version string) string {
	sep := req.PinSep
	if sep == "" {
		sep = "@"
	}
	return req.PinPrefix + req.Name + sep + version
}

// LatestOutcome is the result of Gate.TranslateLatest.
type LatestOutcome struct {
	// Translated is true when Version holds a resolved exact version that must
	// replace OrigSpec in both the audit and the delegated command's argv.
	Translated bool
	// Version is the chosen exact version when Translated is true.
	Version string
	// Code is non-zero when the command must stop (100 policy refusal when no
	// version passes the cooldown, or 102 missing registry metadata). The final
	// refusal line has already been printed.
	Code int
}

// TranslateLatest resolves an explicit public `@latest` target to the newest
// exact version outside install.cooldown_days, skipping private registries,
// non-default registries, and offline stub-only test seams.
func (g *Gate) TranslateLatest(req LatestRequest) LatestOutcome {
	if g.latestSkip {
		return LatestOutcome{}
	}
	if g.latestBase == "" {
		if _, oldSeam := seam.Value("releases_old"); oldSeam {
			if _, hasBase := seam.Value("releases_base"); !hasBase {
				return LatestOutcome{}
			}
		}
	}
	if req.Name == "" {
		return LatestOutcome{}
	}
	ecoKey, privEco, auditEco, ok := canonicalLatestEcosystem(req.Ecosystem)
	if !ok {
		return LatestOutcome{}
	}
	view, err := privtrust.Load(privtrust.StoresForConfigRoot(g.Host.Roots.Config))
	if err != nil {
		return LatestOutcome{Code: g.refuse(host.Policy,
			"safe: BLOCKED %s — the private-registry stores cannot be read; repair private-registries.json or follow.signers, then retry; details: safe explain",
			laneredact.Text(req.Command))}
	}
	if view.Match(privEco, req.Name).Lane != "none" || view.Match(privEco, strings.ToLower(req.Name)).Lane != "none" {
		return LatestOutcome{}
	}
	if g.EffectiveSource(req.Name, auditEco) != "implicit-default" {
		return LatestOutcome{}
	}
	if ecoKey == "go" && !publicGoCaller(g.Host.Caller, req.Name, g.latestBase) {
		return LatestOutcome{}
	}
	return translateLatestResolved(g.Host.Roots, req, ecoKey, g.latestBase, func(format string, args ...any) {
		g.errorf(format, args...)
	}, func(code int, format string, args ...any) int {
		return g.refuse(code, format, args...)
	})
}

// TranslateLatestStandalone resolves an explicit `@latest` target for callers
// outside gate.Gate (such as `safe run` / `npx` / `bunx` / `uvx`), skipping
// private registries, custom npm/Python index environment overrides, and
// offline stub-only test seams.
func TranslateLatestStandalone(r roots.Roots, caller *callerenv.Env, stderr io.Writer, req LatestRequest) LatestOutcome {
	if _, oldSeam := seam.Value("releases_old"); oldSeam {
		if _, hasBase := seam.Value("releases_base"); !hasBase {
			return LatestOutcome{}
		}
	}
	if req.Name == "" {
		return LatestOutcome{}
	}
	ecoKey, privEco, _, ok := canonicalLatestEcosystem(req.Ecosystem)
	if !ok {
		return LatestOutcome{}
	}
	view, err := privtrust.Load(privtrust.StoresForConfigRoot(r.Config))
	if err != nil {
		fmt.Fprintf(stderr, "safe: BLOCKED %s — the private-registry stores cannot be read; repair private-registries.json or follow.signers, then retry; details: safe explain\n", laneredact.Text(req.Command))
		return LatestOutcome{Code: host.Policy}
	}
	if view.Match(privEco, req.Name).Lane != "none" || view.Match(privEco, strings.ToLower(req.Name)).Lane != "none" {
		return LatestOutcome{}
	}
	if !publicStandaloneEnv(caller, ecoKey, req.Name) {
		return LatestOutcome{}
	}
	return translateLatestResolved(r, req, ecoKey, "", func(format string, args ...any) {
		fmt.Fprintf(stderr, format+"\n", args...)
	}, func(code int, format string, args ...any) int {
		fmt.Fprintf(stderr, format+"\n", args...)
		return code
	})
}

func canonicalLatestEcosystem(name string) (laneEco, privEco, auditEco string, ok bool) {
	switch strings.ToLower(name) {
	case "npm", "bun":
		return "npm", "npm", "npm", true
	case "python", "py", "uv", "pip", "pipx", "pypi":
		return "python", "python", "python", true
	case "rust", "cargo":
		return "cargo", "cargo", "rust", true
	case "go", "golang":
		return "go", "go", "go", true
	case "php", "composer":
		return "composer", "composer", "php", true
	}
	return "", "", "", false
}

func publicGoCaller(caller *callerenv.Env, modPath, baseOverride string) bool {
	if caller == nil {
		return true
	}
	_, hasSeamBase := seam.Value("releases_base")
	if baseOverride == "" && !hasSeamBase {
		if gp := strings.TrimSpace(caller.Get("GOPROXY")); gp != "" {
			first, _, _ := strings.Cut(strings.ReplaceAll(gp, "|", ","), ",")
			first = strings.TrimSuffix(strings.TrimSpace(first), "/")
			if first != "" && first != "https://proxy.golang.org" {
				return false
			}
		}
	}
	for _, key := range []string{"GOPRIVATE", "GONOPROXY", "GONOSUMDB"} {
		if privtrust.MatchPrefixPatterns(caller.Get(key), modPath) {
			return false
		}
	}
	return true
}

func publicStandaloneEnv(caller *callerenv.Env, ecoKey, name string) bool {
	if caller == nil {
		return true
	}
	switch ecoKey {
	case "npm":
		for _, k := range []string{"npm_config_registry", "NPM_CONFIG_REGISTRY", "BUN_CONFIG_REGISTRY"} {
			if v := strings.TrimRight(strings.TrimSpace(caller.Get(k)), "/"); v != "" && v != "https://registry.npmjs.org" && v != "https://registry.yarnpkg.com" {
				return false
			}
		}
		if scope, _, scoped := strings.Cut(name, "/"); scoped && strings.HasPrefix(name, "@") {
			for _, k := range []string{"npm_config_" + scope + ":registry", "NPM_CONFIG_" + scope + ":registry"} {
				if v := strings.TrimRight(strings.TrimSpace(caller.Get(k)), "/"); v != "" && v != "https://registry.npmjs.org" && v != "https://registry.yarnpkg.com" {
					return false
				}
			}
		}
	case "python":
		for _, k := range []string{"PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_FIND_LINKS", "UV_INDEX_URL", "UV_DEFAULT_INDEX", "UV_INDEX", "UV_EXTRA_INDEX_URL", "UV_FIND_LINKS"} {
			if v := strings.TrimRight(strings.TrimSpace(caller.Get(k)), "/"); v != "" && v != "https://pypi.org/simple" && v != "https://pypi.org" {
				return false
			}
		}
		for _, k := range []string{"PIP_NO_INDEX", "UV_NO_INDEX"} {
			switch strings.ToLower(strings.TrimSpace(caller.Get(k))) {
			case "1", "true", "t", "yes", "y", "on":
				return false
			}
		}
	}
	return true
}

func readCooldownDays(configRoot string) (int, string) {
	raw, err := jsonfile.ReadRegular(configRoot + "/run/config.json")
	if err != nil || strictjson.ExactDocument(raw) != nil {
		return 3, ""
	}
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil {
		return 3, ""
	}
	install, _ := doc["install"].(map[string]any)
	switch value := install["cooldown_days"].(type) {
	case float64:
		if value < 0 || value != math.Trunc(value) {
			return 3, ""
		}
		if value > projectlane.MaxCooldownDays {
			return 3, strconv.FormatFloat(value, 'f', -1, 64)
		}
		return int(value), ""
	case string:
		if value == "" || strings.Trim(value, "0123456789") != "" {
			return 3, ""
		}
		digits := strings.TrimLeft(value, "0")
		days, err := strconv.Atoi("0" + digits)
		if errors.Is(err, strconv.ErrRange) || days > projectlane.MaxCooldownDays {
			return 3, value[:min(len(value), 40)]
		}
		return days, ""
	}
	return 3, ""
}

func translateLatestResolved(r roots.Roots, req LatestRequest, ecoKey, baseOverride string, say func(string, ...any), refuse func(int, string, ...any) int) LatestOutcome {
	cooldownDays, badCooldown := readCooldownDays(r.Config)
	if badCooldown != "" {
		return LatestOutcome{Code: refuse(host.Policy,
			"safe: BLOCKED %s — the configuration key install.cooldown_days is %s, which safe cannot honour (a whole number of days from 0 to %d); set install.cooldown_days in the operator's run configuration, then retry; details: safe explain",
			laneredact.Text(req.Command), laneredact.Text(badCooldown), projectlane.MaxCooldownDays)}
	}
	eco, ok := projectlane.EcosystemOf(ecoKey)
	if !ok {
		return LatestOutcome{}
	}

	ctx, cancel := context.WithTimeout(context.Background(), latestTimeout)
	defer cancel()
	now := time.Now().UTC()

	res, failure := queryPublicLatest(ctx, ecoKey, eco, req.Name, now, cooldownDays, baseOverride)
	if failure != "" {
		if failure == "the registry answered HTTP 404" {
			return LatestOutcome{Code: refuse(host.Policy,
				"safe: BLOCKED %s — cannot translate %s: the registry answered HTTP 404 (package not found on the public registry); check the package name or pin an exact version (%s %s); details: safe explain",
				laneredact.Text(req.Command), laneredact.Text(req.OrigSpec),
				laneredact.Text(req.Command), laneredact.Text(req.pin("<version>")))}
		}
		return LatestOutcome{Code: refuse(host.Operator,
			"safe: BLOCKED %s — cannot translate %s: %s (audit-infrastructure failure, not a package finding); retry when the registry is reachable, or pin an exact version (%s %s); details: safe explain",
			laneredact.Text(req.Command), laneredact.Text(req.OrigSpec), laneredact.Text(failure),
			laneredact.Text(req.Command), laneredact.Text(req.pin("<version>")))}
	}
	if res.Missing != "" {
		return LatestOutcome{Code: refuse(host.Operator,
			"safe: BLOCKED %s — cannot translate %s: %s (audit-infrastructure failure, not a package finding); retry when the registry answers completely, or pin an exact version (%s %s); details: safe explain",
			laneredact.Text(req.Command), laneredact.Text(req.OrigSpec), laneredact.Text(res.Missing),
			laneredact.Text(req.Command), laneredact.Text(req.pin("<version>")))}
	}
	if res.Version == "" {
		safeName := laneredact.Text(req.Name)
		safeOrig := laneredact.Text(req.OrigSpec)
		safeTag := laneredact.Text(res.TagVersion)
		if res.NoStable {
			return LatestOutcome{Code: refuse(host.Policy,
				"safe: BLOCKED %s — no stable version of %s is available for %s (newest release is prerelease %s@%s); safe will not select a prerelease automatically; pin the exact prerelease explicitly if you want it (%s %s); details: safe explain",
				laneredact.Text(req.Command), safeName, safeOrig, safeName, safeTag,
				laneredact.Text(req.Command), laneredact.Text(req.pin(res.TagVersion)))}
		}
		if res.AllWithdrawn {
			return LatestOutcome{Code: refuse(host.Policy,
				"safe: BLOCKED %s — no non-deprecated/non-yanked stable version of %s is available for %s (%s is %s@%s, deprecated/yanked); choose another package or pin an exact version explicitly (%s %s); details: safe explain",
				laneredact.Text(req.Command), safeName, safeOrig, safeOrig, safeName, safeTag,
				laneredact.Text(req.Command), laneredact.Text(req.pin(res.TagVersion)))}
		}
		next := fmt.Sprintf("%s@%s is the first that will, on %s", safeName, laneredact.Text(res.NextVersion), res.NextInstallable)
		hintVer := res.TagVersion
		if res.TagWithdrawn || res.TagPrerelease {
			hintVer = res.NextVersion
		}
		tagDetail := fmt.Sprintf("%s is %s@%s", safeOrig, safeName, safeTag)
		if !res.TagPublished.IsZero() {
			tagDetail += ", published " + res.TagPublished.UTC().Format(time.RFC3339Nano)
		}
		return LatestOutcome{Code: refuse(host.Policy,
			"safe: BLOCKED %s — no version of %s passes the %d-day cooldown (%s; %s); retry on or after %s, or run `%s %s` at an operator terminal; details: safe explain",
			laneredact.Text(req.Command), safeName, cooldownDays, tagDetail, next, res.NextInstallable,
			laneredact.Text(req.Command), laneredact.Text(req.pin(hintVer)))}
	}

	safeOrig := laneredact.Text(req.OrigSpec)
	safePinned := laneredact.Text(req.pin(res.Version))
	ver, tag := laneredact.Text(res.Version), laneredact.Text(res.TagVersion)
	switch {
	case res.Translated && res.TagWithdrawn:
		if res.Published.IsZero() {
			say("safe: translated %s -> %s (latest %s is deprecated/yanked; chosen %s)",
				safeOrig, safePinned, tag, ver)
		} else {
			say("safe: translated %s -> %s (latest %s is deprecated/yanked; chosen %s published %s, %d days old)",
				safeOrig, safePinned, tag, ver, res.Published.UTC().Format("2006-01-02"), res.AgeDays)
		}
	case res.Translated && res.TagPrerelease:
		if res.Published.IsZero() {
			say("safe: translated %s -> %s (latest %s is a prerelease; chosen stable %s)",
				safeOrig, safePinned, tag, ver)
		} else {
			say("safe: translated %s -> %s (latest %s is a prerelease; chosen stable %s published %s, %d days old)",
				safeOrig, safePinned, tag, ver, res.Published.UTC().Format("2006-01-02"), res.AgeDays)
		}
	case res.Translated:
		say("safe: translated %s -> %s (latest %s published %s is inside the %d-day cooldown, installable on %s; chosen %s published %s, %d days old)",
			safeOrig, safePinned, tag, res.TagPublished.UTC().Format("2006-01-02"), cooldownDays, res.TagInstallable,
			ver, res.Published.UTC().Format("2006-01-02"), res.AgeDays)
	case cooldownDays == 0:
		say("safe: resolved %s -> %s (cooldown: off)", safeOrig, safePinned)
	default:
		say("safe: resolved %s -> %s (published %s, %d days old)", safeOrig, safePinned, res.Published.UTC().Format("2006-01-02"), res.AgeDays)
	}
	return LatestOutcome{Translated: true, Version: res.Version}
}

func newPublicReader(reg releases.Registry, baseOverride string) *releases.Reader {
	reader := &releases.Reader{Parallel: 4, Registry: reg}
	if baseOverride != "" {
		reader.BaseFor = func(string) string { return baseOverride }
		return reader
	}
	if base, ok := seam.Value("releases_base"); ok {
		reader.BaseFor = func(string) string { return base }
	}
	return reader
}

func queryPublicLatest(ctx context.Context, ecoKey string, eco projectlane.Ecosystem, name string, now time.Time, cooldownDays int, baseOverride string) (projectlane.LatestResult, string) {
	switch ecoKey {
	case "npm":
		reader := newPublicReader(releases.NPM, baseOverride)
		doc, fail := reader.Every(ctx, name, releases.NPMHost)
		if fail != "" {
			return projectlane.LatestResult{}, fail
		}
		return projectlane.TranslateLatest(doc, eco, now, cooldownDays, ""), ""
	case "python":
		reader := newPublicReader(releases.PyPI, baseOverride)
		norm := privtrust.NormalizeName("python", name)
		doc, fail := reader.Every(ctx, norm, releases.PyPIHost)
		if fail != "" {
			return projectlane.LatestResult{}, fail
		}
		return projectlane.TranslateLatestOptions(doc, eco, now, cooldownDays, "", projectlane.LatestOptions{Untagged: true}), ""
	case "cargo":
		reader := newPublicReader(releases.CratesIO, baseOverride)
		doc, fail := reader.Every(ctx, name, releases.CratesIOHost)
		if fail != "" {
			return projectlane.LatestResult{}, fail
		}
		return projectlane.TranslateLatestOptions(doc, eco, now, cooldownDays, "", projectlane.LatestOptions{Untagged: true}), ""
	case "composer":
		reader := newPublicReader(releases.Packagist, baseOverride)
		doc, fail := reader.Every(ctx, strings.ToLower(name), releases.PackagistHost)
		if fail != "" {
			return projectlane.LatestResult{}, fail
		}
		return projectlane.TranslateLatestOptions(doc, eco, now, cooldownDays, "", projectlane.LatestOptions{Untagged: true}), ""
	case "go":
		return queryPublicGoLatest(ctx, eco, name, now, cooldownDays, baseOverride)
	}
	return projectlane.LatestResult{}, "unsupported ecosystem"
}

func queryPublicGoLatest(ctx context.Context, eco projectlane.Ecosystem, target string, now time.Time, cooldownDays int, baseOverride string) (projectlane.LatestResult, string) {
	reader := newPublicReader(releases.GoProxy, baseOverride)
	latestReader := newPublicReader(releases.GoProxyLatest, baseOverride)
	prefix := target
	var lastFail string
	for {
		latestDoc, latestFail := latestReader.Every(ctx, prefix, releases.GoProxyHost)
		hasLatest := latestFail == "" && latestDoc.DistTags["latest"] != ""
		if !hasLatest && latestFail != "" && latestFail != "the registry answered HTTP 404" {
			return projectlane.LatestResult{}, latestFail
		}
		if hasLatest {
			quick := projectlane.TranslateLatestOptions(latestDoc, eco, now, cooldownDays, "", projectlane.LatestOptions{})
			if quick.Missing == "" && quick.Version != "" && !quick.Translated {
				return quick, ""
			}
		}

		listDoc, listFail := reader.Every(ctx, prefix, releases.GoProxyHost)
		if listFail != "" {
			if listFail == "the registry answered HTTP 404" {
				lastFail = listFail
				if hasLatest {
					return projectlane.TranslateLatestOptions(latestDoc, eco, now, cooldownDays, "", projectlane.LatestOptions{}), ""
				}
				parent := path.Dir(prefix)
				if parent == "." || parent == "/" || !strings.Contains(parent, "/") {
					break
				}
				prefix = parent
				continue
			}
			return projectlane.LatestResult{}, listFail
		}
		if listDoc.Times == nil {
			listDoc.Times = map[string]string{}
		}
		if listDoc.Listed == nil {
			listDoc.Listed = map[string]bool{}
		}
		if listDoc.DistTags == nil {
			listDoc.DistTags = map[string]string{}
		}
		opts := projectlane.LatestOptions{
			Untagged: !hasLatest,
			FetchTime: func(v string) (time.Time, bool, string) {
				results := reader.Read(ctx, []releases.Query{{Name: prefix, Version: v, Host: releases.GoProxyHost}})
				if len(results) == 0 {
					return time.Time{}, false, "no publish time read"
				}
				if !results[0].OK {
					return time.Time{}, false, results[0].Failure
				}
				return results[0].Published, results[0].Bounded, ""
			},
		}
		if hasLatest {
			tagVer := latestDoc.DistTags["latest"]
			listDoc.DistTags["latest"] = tagVer
			listDoc.Listed[tagVer] = true
			if t := latestDoc.Times[tagVer]; t != "" {
				listDoc.Times[tagVer] = t
			}
		}
		listDoc.Name = prefix
		return projectlane.TranslateLatestOptions(listDoc, eco, now, cooldownDays, "", opts), ""
	}
	if lastFail == "" {
		lastFail = "the registry answered HTTP 404"
	}
	return projectlane.LatestResult{}, lastFail
}
