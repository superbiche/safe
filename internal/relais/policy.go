package relais

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/strictjson"
)

var (
	memberPattern       = regexp.MustCompile(`^[a-z_]+$`)
	advisoryIDPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	composerNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*$`)
)

// ParsePolicy strictly decodes a policy document: one JSON object, no
// repeated or unknown members, then the same validation as Plan. Errors are
// shown to operators. Never include a supplied member name or value.
func ParsePolicy(raw []byte) (Policy, error) {
	if err := strictjson.RejectRepeatedMembers(raw); err != nil {
		return Policy{}, fmt.Errorf("policy: invalid JSON or repeated member")
	}
	if err := strictjson.ExactDocument(raw); err != nil {
		return Policy{}, fmt.Errorf("policy: expected one JSON document")
	}
	// encoding/json matches member names case-insensitively; the contract
	// does not.
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil || members == nil {
		return Policy{}, fmt.Errorf("policy: not a JSON object")
	}
	for key, value := range members {
		if !memberPattern.MatchString(key) || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return Policy{}, fmt.Errorf("policy: unknown or null field")
		}
	}
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Policy{}, fmt.Errorf("policy: invalid document structure")
	}
	if dec.More() {
		return Policy{}, fmt.Errorf("policy: multiple JSON documents")
	}
	if _, err := validatePolicy(p); err != nil {
		return Policy{}, err
	}
	return p, nil
}

// policy is a validated Policy with parsed times and canonical names.
type policy struct {
	Policy
	name         string // canonical
	scripts      []string
	exposureAt   *time.Time
	announcedFor *time.Time
	disclosedAt  *time.Time
	verifiedAt   *time.Time
}

func validatePolicy(p Policy) (policy, error) {
	out := policy{Policy: p}
	fail := func(format string, args ...any) (policy, error) {
		return policy{}, fmt.Errorf("policy: "+format, args...)
	}
	switch p.Tier {
	case TierRoutine, TierEmergency, TierImmediate:
	default:
		return fail("tier must be routine, emergency or immediate")
	}
	if p.CooldownDays < 0 || p.CooldownDays > MaxCooldownDays {
		return fail("cooldown_days must be within 0..%d", MaxCooldownDays)
	}
	if p.Ecosystem != cidelta.EcosystemNPM && p.Ecosystem != cidelta.EcosystemComposer {
		return fail("ecosystem must be npm or composer")
	}

	if p.Name == "" {
		if p.Tier != TierRoutine {
			return fail("%s tier requires name, from and advisory", p.Tier)
		}
		if p.From != "" || p.To != "" || p.Advisory != "" || p.ObservedVersion != "" || p.VerifiedAt != "" {
			return fail("from, to, advisory and the service observation require name")
		}
	} else {
		name, ok := canonicalName(p.Ecosystem, p.Name)
		if !ok {
			return fail("invalid package name")
		}
		out.name = name
		if !validVersion(p.From) {
			return fail("from must be an exact version")
		}
		if p.To != "" {
			if !validVersion(p.To) {
				return fail("to must be an exact version")
			}
			if p.To == p.From {
				return fail("from and to must differ")
			}
		}
		if p.Advisory == "" && p.Tier != TierRoutine {
			return fail("%s tier requires advisory", p.Tier)
		}
		if p.Advisory != "" && (len(p.Advisory) > projectlane.MaxClosureAdvisoryIDLen || !advisoryIDPattern.MatchString(p.Advisory)) {
			return fail("malformed advisory id")
		}
	}

	var err error
	if out.exposureAt, err = optionalInstant("exposure_at", p.ExposureAt); err != nil {
		return policy{}, err
	}
	if out.announcedFor, err = optionalInstant("announced_for", p.AnnouncedFor); err != nil {
		return policy{}, err
	}
	if out.disclosedAt, err = optionalInstant("disclosed_at", p.DisclosedAt); err != nil {
		return policy{}, err
	}
	if out.verifiedAt, err = optionalInstant("verified_at", p.VerifiedAt); err != nil {
		return policy{}, err
	}
	switch p.Tier {
	case TierRoutine:
		if out.exposureAt != nil || out.announcedFor != nil || out.disclosedAt != nil {
			return fail("routine tier takes no exposure_at, announced_for or disclosed_at")
		}
	case TierEmergency:
		if out.exposureAt == nil {
			return fail("emergency tier requires exposure_at")
		}
		if out.announcedFor != nil || out.disclosedAt != nil {
			return fail("emergency tier takes no announced_for or disclosed_at")
		}
	case TierImmediate:
		if out.announcedFor == nil && out.disclosedAt == nil {
			return fail("immediate tier requires announced_for or disclosed_at")
		}
		if out.exposureAt != nil {
			return fail("immediate tier takes no exposure_at")
		}
	}

	if (p.ObservedVersion == "") != (out.verifiedAt == nil) {
		return fail("observed_version and verified_at go together")
	}
	if p.ObservedVersion != "" && !validVersion(p.ObservedVersion) {
		return fail("observed_version must be an exact version")
	}

	seen := make(map[string]struct{}, len(p.Scripts))
	for i, s := range p.Scripts {
		name, ok := canonicalName(p.Ecosystem, s)
		if !ok {
			return fail("scripts[%d]: invalid package name", i)
		}
		if _, dup := seen[name]; dup {
			return fail("scripts[%d]: duplicate package name", i)
		}
		seen[name] = struct{}{}
		out.scripts = append(out.scripts, name)
	}
	out.scripts = sortedUnique(out.scripts)
	return out, nil
}

func optionalInstant(field, value string) (*time.Time, error) {
	if value == "" {
		return nil, nil
	}
	t, err := cidelta.ParseUTCInstant(value)
	if err != nil {
		return nil, fmt.Errorf("policy: %s: %w", field, err)
	}
	return &t, nil
}

func validToken(s string, maxLen int) bool {
	if s == "" || len(s) > maxLen {
		return false
	}
	return strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) < 0
}

func validVersion(v string) bool { return validToken(v, projectlane.MaxClosureVersionLen) }

// canonicalName validates a package name and returns the form cidelta
// compares on: Composer names are case-insensitive, npm names are exact.
func canonicalName(ecosystem, name string) (string, bool) {
	if !validToken(name, projectlane.MaxClosureNameLen) {
		return "", false
	}
	if ecosystem == cidelta.EcosystemComposer {
		lower := strings.ToLower(name)
		if !composerNamePattern.MatchString(lower) || strings.Contains(lower, "..") {
			return "", false
		}
		return lower, true
	}
	if strings.HasPrefix(name, "@") {
		parts := strings.Split(name, "/")
		return name, len(parts) == 2 && len(parts[0]) > 1 && parts[1] != ""
	}
	return name, !strings.Contains(name, "/")
}
