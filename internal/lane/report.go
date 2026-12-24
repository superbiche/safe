//go:build linux

package lane

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
)

// sayReport prints what the decision rests on, before the last line.
func (r *Run) sayReport(d *decision) {
	report := d.report
	if r.Plan.Frozen {
		r.Say("%s %s: the lockfile holds %d entries and %s installs the ones %s selects from it; %s has no differential",
			r.Manager.Tool(), r.Verb, len(d.target.Occurrences), r.Verb, r.Manager.Tool(), r.Verb)
	} else {
		r.Say("%s %s: %d packages added, %d changed, %d removed", r.Manager.Tool(), r.Verb,
			len(report.Difference.Added), len(report.Difference.Changed), len(report.Difference.Removed))
	}
	r.Say("%s", advisoryLine(report.Advisories))
	if !r.npm() {
		for _, line := range advisoryNames(report.Advisories) {
			r.Say("%s", laneredact.Text(line))
		}
	}
	complete := 0
	for _, id := range d.evidence.Identities {
		if id.Coverage == "complete" {
			complete++
		}
	}
	r.Say("evidence: %d of %d identities read completely; blocklist checked by name (%d hits)", complete, len(d.evidence.Identities), len(d.evidence.Blocklist))
	for _, line := range r.cooldownLines(*report.Cooldown) {
		r.Say("%s", laneredact.Text(line))
	}
	r.Say("%s", laneredact.Text(socketLine(*report.Socket)))
	if line := bundleLine(*report.Bundles); line != "" {
		r.Say("%s", line)
	}
	if line := privateLine(report.PrivateArtifacts); line != "" {
		r.Say("%s", laneredact.Text(line))
	}
	if line := unattestedLine(report.Unattested); line != "" {
		r.Say("%s", laneredact.Text(line))
	}
	if r.Plan.Frozen {
		r.Say("%s", r.frozenLine(d))
	}
	r.sayBaseline()
}

var severityRank = map[string]int{"low": 1, "moderate": 2, "high": 3, "critical": 4}

func highest(severities []string) string {
	if len(severities) == 0 {
		return "none"
	}
	best := slices.MaxFunc(severities, func(a, b string) int { return severityRank[a] - severityRank[b] })
	if severityRank[best] == 0 {
		return "unknown"
	}
	return best
}

func advisoryLine(a projectlane.AdvisoryReport) string {
	var severities []string
	exposed, below := 0, 0
	for _, present := range a.AlreadyPresent {
		severities = append(severities, present.Severity)
		if present.ExposureChanged {
			exposed++
		}
	}
	for _, introduced := range a.Introduced {
		if introduced.Class == "below_high" {
			below++
		}
	}
	line := fmt.Sprintf("advisories: %d fixed, %d already present (highest: %s)", len(a.Fixed), len(a.AlreadyPresent), highest(severities))
	if exposed > 0 {
		line += fmt.Sprintf(", exposure changed on %d", exposed)
	}
	line += fmt.Sprintf(", %d introduced below high", below)
	if gating := len(a.Introduced) - below; gating > 0 {
		line += fmt.Sprintf(", %d introduced at high or above", gating)
	}
	return line
}

// npm reports whether the command is npm's, whose text scripts already read:
// what the lane says better for the others leaves npm's as it was.
func (r *Run) npm() bool { return r.Manager.Ecosystem() == "npm" }

// advisoryNames names the fixed advisories, and those that stay, that are high
// or worse: they are why an operator runs an update.
func advisoryNames(a projectlane.AdvisoryReport) (lines []string) {
	var fixed, stay []string
	for _, f := range a.Fixed {
		if severityRank[f.Severity] >= severityRank["high"] {
			fixed = append(fixed, fmt.Sprintf("%s@%s %s (%s)", f.Name, strings.Join(f.Versions, ", "), f.ID, f.Severity))
		}
	}
	for _, p := range a.AlreadyPresent {
		if severityRank[p.Severity] >= severityRank["high"] {
			stay = append(stay, fmt.Sprintf("%s@%s %s (%s)", p.Name, strings.Join(p.VersionsAfter, ", "), p.ID, p.Severity))
		}
	}
	for _, list := range []struct {
		what  string
		names []string
	}{{"fixed", fixed}, {"still there", stay}} {
		if more := len(list.names) - maxNamed; more > 0 {
			list.names = append(list.names[:maxNamed], fmt.Sprintf("and %d more", more))
		}
		if len(list.names) > 0 {
			lines = append(lines, list.what+": "+strings.Join(list.names, "; "))
		}
	}
	return lines
}

const maxNamed = 10

func (r *Run) cooldownLines(c projectlane.CooldownReport) []string {
	var line string
	switch {
	case c.Days == 0:
		line = "cooldown: off (install.cooldown_days is 0)"
	case c.Skipped > 0:
		line = fmt.Sprintf("cooldown: not judged for %d introduced version(s): an established block ended the command before their publish times were read", c.Skipped)
	default:
		line = fmt.Sprintf("cooldown: %d introduced version(s) judged against the %d-day window", c.Checked, c.Days)
		if r.Plan.AgeFilter {
			line += fmt.Sprintf(" (%s's release-age filter is set to the same window on the projection)", r.Manager.Tool())
		}
		var waived []string
		for _, w := range c.Waived {
			waived = append(waived, fmt.Sprintf("%s@%s (fixes %s)", w.Name, w.Version, strings.Join(w.Remediates, ", ")))
		}
		if len(waived) > 0 {
			line += "; waived as the security fix it names: " + strings.Join(waived, ", ")
		}
	}
	lines := []string{line}
	if len(c.Missing) > 0 {
		lines = append(lines, fmt.Sprintf("publish times: %d could not be read, so the cooldown was not judged for them", len(c.Missing)))
	}
	return lines
}

func socketLine(s projectlane.SocketReport) string {
	var scored []string
	left := map[string][]string{}
	var reasons []string
	for _, root := range s.Roots {
		label := root.Name + "@" + root.Version
		if why := root.Unscored; why != "" {
			if left[why] == nil {
				reasons = append(reasons, why)
			}
			left[why] = append(left[why], label)
			continue
		}
		label += ": " + root.Outcome
		if root.Cached {
			label += " (cache)"
		}
		if root.Outcome == projectlane.SocketUnavailable {
			label += " — " + root.Line
		}
		scored = append(scored, label)
	}
	line := fmt.Sprintf("socket: %d named root(s) scored", len(scored))
	if len(scored) > 0 {
		line += " (" + strings.Join(scored, ", ") + ")"
	}
	for _, why := range reasons {
		line += fmt.Sprintf("; %d not scored, %s (%s)", len(left[why]), why, strings.Join(left[why], ", "))
	}
	line += "; no other artifact is scored, a blocking result already in the cache counts for any artifact of the target"
	if s.CacheGap != "" {
		line += "; the cache could not be read"
	}
	return line
}

func bundleLine(b projectlane.BundleReport) string {
	asked := b.Verified + b.Refused + b.Unread
	switch {
	case b.Skipped > 0:
		return fmt.Sprintf("bundles: %d bundled entries not compared with the tarballs that carry them: an established block ended the command first", b.Skipped)
	case asked == 0:
		return ""
	}
	line := fmt.Sprintf("bundles: %d of %d bundled entries are what the tarball that carries them holds", b.Verified, asked)
	if b.Refused > 0 {
		line += fmt.Sprintf("; %d are not", b.Refused)
	}
	if b.Unread > 0 {
		line += fmt.Sprintf("; %d could not be compared", b.Unread)
	}
	return line
}

func privateLine(artifacts []projectlane.PrivateArtifact) string {
	if len(artifacts) == 0 {
		return ""
	}
	var shown []string
	for _, a := range artifacts[:min(len(artifacts), 10)] {
		shown = append(shown, fmt.Sprintf("%s@%s (%s, %s)", a.Name, a.Version, strings.Join(a.Registries, ","), a.Origin))
	}
	line := fmt.Sprintf("private origins: %d trusted artifact(s) bound to their registered origin (no public evidence read: advisories, Socket, publish dates): %s", len(artifacts), strings.Join(shown, ", "))
	if more := len(artifacts) - len(shown); more > 0 {
		line += fmt.Sprintf(", and %d more", more)
	}
	return line
}

// unattestedLine names the packages about which there is nothing to read.
func unattestedLine(artifacts []projectlane.UnattestedArtifact) string {
	if len(artifacts) == 0 {
		return ""
	}
	why := map[string]string{projectlane.UnattestedBranch: "a branch", projectlane.UnattestedLocal: "this project's own code"}
	var shown []string
	for _, a := range artifacts[:min(len(artifacts), maxNamed)] {
		text := why[a.Why]
		if text == "" {
			text = "from " + a.Origin
		}
		if a.Introduced {
			text += ", new here"
		}
		shown = append(shown, a.Name+"@"+a.Version+" ("+text+")")
	}
	line := fmt.Sprintf("not judged: %d package(s) that no public record speaks for, and whose names are sent to no service unless they are branches of the public registry: %s", len(artifacts), strings.Join(shown, ", "))
	if more := len(artifacts) - len(shown); more > 0 {
		line += fmt.Sprintf(", and %d more", more)
	}
	return line
}

// frozenLine says what was checked of a command that has no difference: malice
// over every entry, and the advisories as a report.
func (r *Run) frozenLine(d *decision) string {
	wanted := publicRegistry(d.target)
	read := 0
	for _, id := range d.evidence.Identities {
		if id.Coverage == "complete" && wanted[identity{Name: id.Name, Version: id.Version}] {
			read++
		}
	}
	line := fmt.Sprintf("%s %s: %d entries of the lockfile ", r.Manager.Tool(), r.Verb, len(d.target.Occurrences))
	if read == len(wanted) {
		line += "checked for malice (blocklist by name, known-malware records)"
	} else {
		line += fmt.Sprintf("submitted for the malice check (blocklist by name checked; known-malware records read for %d of %d identities of the target, the rest unread)", read, len(wanted))
	}
	present := d.report.Advisories.AlreadyPresent
	line += fmt.Sprintf("; baseline: %s; %d advisories already present", r.base.Kind, len(present))
	counts := map[string]int{}
	for _, a := range present {
		severity := a.Severity
		if severityRank[severity] == 0 {
			severity = "unknown"
		}
		counts[severity]++
	}
	var parts []string
	for _, severity := range []string{"critical", "high", "moderate", "low", "unknown"} {
		if counts[severity] > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", severity, counts[severity]))
		}
	}
	if len(parts) > 0 {
		line += " (" + strings.Join(parts, ", ") + ")"
	}
	return line
}

func publicRegistry(graph projectlane.Graph) map[identity]bool {
	out := map[identity]bool{}
	for _, o := range graph.Occurrences {
		if o.Kind == "registry" && o.Public {
			out[o.Identity()] = true
		}
	}
	return out
}

// sayDisk counts what the lockfile on disk adds to the baseline. Those entries
// are in the plan, so the decision judged them as introduced.
func (r *Run) sayDisk(d *decision) *Stop {
	if r.Plan.Before == "" || r.base.IsDisk {
		return nil
	}
	hosts, stop := r.Hosts()
	if stop != nil {
		return stop
	}
	disk, err := r.Manager.Graph(r, r.Plan.Before, hosts)
	if err != nil {
		return Missing("the lockfile on disk could not be compared with the baseline", "rerun install.sh and retry")
	}
	type artifact struct{ name, version, origin, integrity string }
	kept := map[artifact]bool{}
	for _, o := range d.target.Occurrences {
		kept[artifact{o.Name, o.Version, o.Origin, o.Integrity}] = true
	}
	count := 0
	for _, added := range projectlane.Diff(d.baseline, disk).Introduced {
		if kept[artifact{added.Name, added.Version, added.Origin, added.Integrity}] {
			count++
		}
	}
	r.Say("the lockfile on disk is not the baseline: %d entries added on disk and kept in the judged target were judged as introduced", count)
	return nil
}

var plainAdvisory = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,79}$`)

// advisoryPage is the public page of an advisory. The identifier comes from a
// service: one that is not a plain identifier gets no link.
func advisoryPage(id string) string {
	if !plainAdvisory.MatchString(id) {
		return ""
	}
	return "https://osv.dev/vulnerability/" + id
}

// extraneousNote says that the plan holds the artifact, in every version
// named, only in entries nothing in the project needs. The manager leaves them
// out of a frozen install, and the lane judges them like every entry.
func (r *Run) extraneousNote(report projectlane.Report, name string, versions ...string) string {
	if len(versions) == 0 {
		return ""
	}
	for _, version := range versions {
		if !slices.Contains(report.ExtraneousOnly, identity{Name: name, Version: version}) {
			return ""
		}
	}
	return " (the lockfile holds it only in extraneous entries, which " + r.Manager.Tool() + " will not install; the lane judges every entry)"
}

func (r *Run) sayExtraneous(d *decision, item projectlane.OutstandingItem) {
	if note := r.extraneousNote(d.report, item.Name, item.Version); note != "" {
		r.Gate.Host.Printf("safe: %s%s\n", named(item.Name, item.Version), note)
	}
}

func andMore(count int, format string) string {
	if count < 1 {
		return ""
	}
	return fmt.Sprintf(format, count)
}

// outcomeText is what is at stake in the first class left, and the way out.
func (r *Run) outcomeText(report projectlane.Report) (stake, todo string) {
	switch class := report.Outcome.Class; {
	case report.Outcome.Status == "unbound":
		return r.unboundText(report)
	case class == "malice":
		return r.maliceText(report)
	case class == "blocking_advisory":
		return r.advisoryText(report, "blocking", "a blocking advisory",
			"choose a version without it, or run the command at an operator terminal to accept that exact artifact (a local exact approval or a followed advisory override also clears it)")
	case class == "adverse_advisory":
		return r.advisoryText(report, "adverse", "a high-severity advisory",
			"choose a version without it, or run the command at an operator terminal to accept that exact artifact (a local exact approval, a followed grant or a followed install allowance also clears it)")
	case class == "wait":
		return r.waitText(report)
	case class == "socket_root":
		return r.socketText(report)
	case class == "private_origin_review":
		return r.privateText(report)
	case class == "missing_evidence":
		return r.gapText(report)
	}
	return "the decision stopped the command", "see the report above"
}

func (r *Run) unboundText(report projectlane.Report) (string, string) {
	const todo = "the lane cannot bind this graph, which has no confirmation for one command; the operator can put this project on the one-shot route, a standing decision at their terminal; no file was written"
	first := report.Bindability.Unbound[0]
	name, version := first.Name, first.Version
	if name == "" {
		name = first.Path
	}
	if version == "" {
		version = "?"
	}
	text := name + "@" + version
	if first.Alias != "" {
		text += " installed as " + first.Alias
	}
	text += ": " + first.Reason
	if first.Detail != "" {
		text += ", " + first.Detail
	}
	return fmt.Sprintf("the projected graph holds %d entry(ies) safe cannot bind (%s)%s", len(report.Bindability.Unbound), text, r.extraneousNote(report, first.Name, first.Version)), todo
}

func (r *Run) maliceText(report projectlane.Report) (string, string) {
	first := report.Malice[0]
	kind := map[string]string{"blocklist": "blocklist entry", "socket_block": "Socket BLOCK", "private_origin": "private-origin violation"}[first.Signal]
	if kind == "" {
		kind = "known-malware record"
	}
	text := kind + " on " + first.Name + "@" + strings.Join(first.Versions, ",")
	if len(first.Mounts) > 0 {
		text += " (the directory name of " + strings.Join(first.Mounts, ", ") + ")"
	}
	why := first.Reason
	if first.ID != "" {
		why = first.ID
		if page := advisoryPage(first.ID); first.Signal == "malware_record" && page != "" {
			why += ", " + page
		}
	}
	text += " (" + why + ")" + r.extraneousNote(report, first.Name, first.Versions...) + andMore(len(report.Malice)-1, " and %d more")
	if first.Signal == "private_origin" {
		return text, "configure " + r.Manager.Tool() + " to fetch it from its registered private origin, or run at an operator terminal to type the one-command override (no public evidence is read for it)"
	}
	return text, "remove it from the dependency graph; nothing clears malice"
}

func (r *Run) advisoryText(report projectlane.Report, class, what, todo string) (string, string) {
	var left []projectlane.IntroducedAdvice
	for _, a := range report.Advisories.Introduced {
		if a.Class == class && !a.Cleared {
			left = append(left, a)
		}
	}
	if len(left) == 0 {
		return "the command introduces " + what, todo
	}
	first := left[0]
	return fmt.Sprintf("the command introduces %s: %s@%s carries %s (%s)%s%s", what, first.Name, strings.Join(first.Versions, ","), first.ID, first.Severity,
		r.extraneousNote(report, first.Name, first.Versions...), andMore(len(left)-1, " and %d more")), todo
}

func (r *Run) waitText(report projectlane.Report) (string, string) {
	const todo = "retry on or after that date, name an older exact version, or run the command at an operator terminal (a standing acceptance of that exact artifact also clears it)"
	var left []projectlane.CooldownWait
	for _, w := range report.Cooldown.Waits {
		if !w.Cleared {
			left = append(left, w)
		}
	}
	if len(left) == 0 {
		return "the command introduces a version inside the cooldown", todo
	}
	first, days := left[0], report.Cooldown.Days
	text := first.Name + "@" + first.Version + " "
	if first.Bounded {
		text += fmt.Sprintf("has no publish time of its own in the registry's document (last modified %s), so it may be inside the %d-day cooldown; it is certainly old enough on %s", first.Published, days, first.Installable)
	} else {
		text += fmt.Sprintf("was published %s and is inside the %d-day cooldown; it becomes installable on %s", first.Published, days, first.Installable)
	}
	if first.Enforced {
		text += " (it fixes " + strings.Join(first.Remediates, ", ") + ", but install.cooldown_security_fix is enforce)"
	}
	return text + r.extraneousNote(report, first.Name, first.Version) + andMore(len(left)-1, " (and %d more)"), todo
}

func (r *Run) socketText(report projectlane.Report) (string, string) {
	var left []projectlane.SocketRootReport
	for _, root := range report.Socket.Roots {
		if !root.Cleared {
			left = append(left, root)
		}
	}
	if len(left) == 0 {
		return "a named package has no clear Socket result", "retry once Socket answers"
	}
	first := left[0]
	if i := slices.IndexFunc(left, func(root projectlane.SocketRootReport) bool { return root.Exit == report.Outcome.Exit }); i > 0 {
		first = left[i]
	}
	var what, todo string
	switch first.Outcome {
	case projectlane.SocketAdverse:
		what, todo = "safe audit verdict WARN (Socket: "+first.Line+")", "name a version without the finding, or run the command at an operator terminal to answer the lane's prompt"
	case projectlane.SocketRateLimited:
		what, todo = "Socket is rate-limited, so its score is missing", "retry once the rate limit clears, or run the command at an operator terminal to approve this command without Socket"
	case projectlane.SocketConsentRequired:
		what, todo = "fresh release inside the Socket window: Socket's behavioral check needs the operator's consent before it is called", "retry once the release is older than the Socket window, or run the command at an operator terminal to answer the Socket consent prompt"
	case projectlane.SocketPending:
		what, todo = "the Socket score for the fresh release is still pending, so this install is not all-green", "retry once Socket has scored the release, or run the command at an operator terminal to confirm the pending score"
	default:
		what, todo = "audit infrastructure is unavailable (not a package finding)", "fix the infra (socket login / wait / safe doctor), or run the command at an operator terminal to proceed without it"
	}
	return first.Name + "@" + first.Version + ": " + what + r.extraneousNote(report, first.Name, first.Version) + andMore(len(left)-1, " (and %d more named root(s))"), todo
}

func (r *Run) privateText(report projectlane.Report) (string, string) {
	const todo = "run the command at an operator terminal to confirm once, or resolve the conflicting registrations with safe run private-registry list / remove"
	var left []projectlane.PrivateReviewItem
	for _, item := range report.PrivateReview {
		if !item.Confirmed {
			left = append(left, item)
		}
	}
	if len(left) == 0 {
		return "a private origin needs a decision", todo
	}
	first := left[0]
	return first.Name + "@" + first.Version + ": " + first.Reason + r.extraneousNote(report, first.Name, first.Version) + andMore(len(left)-1, " (and %d more)"), todo
}

func (r *Run) gapText(report projectlane.Report) (string, string) {
	const (
		registry = "fix connectivity or retry once the registry answers"
		doctor   = "fix connectivity or run safe doctor, then retry"
	)
	var advisories, bundles, cache, untied, sources []projectlane.CoverageGap
	for _, gap := range report.Coverage {
		switch {
		case gap.Cause == projectlane.GapUnattested:
			sources = append(sources, gap)
		case gap.Cause == "bundle":
			bundles = append(bundles, gap)
		case strings.HasPrefix(gap.Gap, "socket cache not read"):
			cache = append(cache, gap)
		case strings.HasPrefix(gap.Gap, "socket root not tied"):
			untied = append(untied, gap)
		case strings.HasPrefix(gap.Gap, "publish time not read: "):
		default:
			advisories = append(advisories, gap)
		}
	}
	times := report.Cooldown.Missing
	about := func(name, version, gap string) string {
		if name == "" {
			return gap
		}
		return name + "@" + version + ": " + gap + r.extraneousNote(report, name, version)
	}
	switch {
	case len(advisories) > 0:
		first := advisories[0]
		return "advisory evidence is missing (" + about(first.Name, first.Version, first.Gap) + ")" + andMore(len(advisories)-1, " and %d more") +
			andMore(len(times), " and %d publish time(s)") + andMore(len(bundles), " and %d bundle(s)") + " — " + breakage, doctor
	case len(times) > 0:
		first := times[0]
		return fmt.Sprintf("%d publish time(s) could not be read, so the cooldown cannot be judged for them (first: %s)%s — %s", len(times),
			about(first.Name, first.Version, first.Gap), andMore(len(bundles), ", and %d bundle(s) could not be compared with their tarball"), breakage), registry
	case len(sources) > 0:
		first := sources[0]
		return "the command brings a package that no public record speaks for (" + about(first.Name, first.Version, first.Gap) + ")" + andMore(len(sources)-1, " and %d more"),
			"run the command at an operator terminal to accept it once (commit the lockfile and later commands take it as the project's own), or register its origin there with safe run private-registry add"
	case len(untied) > 0:
		return strings.TrimPrefix(untied[0].Gap, "socket root not tied: ") + " - the named operand could not be tied to the package " + r.Manager.Tool() + " resolved, so its Socket score was not read" + andMore(len(untied)-1, " (and %d more)"),
			"name the exact version the lockfile will hold (without build metadata or a spelling " + r.Manager.Tool() + " normalises), then retry"
	case len(cache) > 0:
		return "the Socket cache could not be read (" + report.Socket.CacheGap + "), so a known Socket block cannot be ruled out — " + breakage, "fix the Socket cache directory or run safe doctor, then retry"
	case len(bundles) > 0:
		first := bundles[0]
		return "what the lockfile says " + first.Name + "@" + first.Version + " bundles could not be compared with its tarball (" + strings.TrimPrefix(first.Gap, "bundle not read: ") + ")" +
			r.extraneousNote(report, first.Name, first.Version) + andMore(len(bundles)-1, " and %d more") + " — " + breakage, registry
	}
	return "evidence is missing — " + breakage, doctor
}
