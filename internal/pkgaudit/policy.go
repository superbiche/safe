package pkgaudit

import (
	"encoding/json"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/projectlane"
)

// policy is the "install" object of the run configuration. A value that is
// not one a key accepts gives the default of the key, except where that would
// drop a protection the operator asked for.
type policy struct {
	install any

	autoAllow  bool
	tolerate   []string
	trusted    []string
	blocking   []string // severities that block
	socketMode string
	socketFor  []string // ecosystems Socket is asked about
	window     int      // days a release counts as fresh for Socket
	cacheDays  int
}

func (a *Auditor) install() *policy {
	if a.policy != nil {
		return a.policy
	}
	raw, _ := jsonfile.ReadRegular(a.runStore("config.json"))
	document, _ := decode(raw)
	install := member(document, "install")
	p := &policy{
		install: install, autoAllow: member(install, "auto_allow") != false,
		tolerate: words(member(install, "auto_allow_tolerate")), trusted: words(member(install, "trusted_registries")),
		socketMode: text(member(install, "socket", "mode")), socketFor: words(member(install, "socket", "ecosystems")),
		window: days(member(install, "socket", "fresh_window_days"), 7), cacheDays: days(member(install, "socket", "cache_ttl_days"), 7),
	}
	if !slices.Contains([]string{"always", "auto", "never"}, p.socketMode) {
		p.socketMode = "auto"
	}
	if len(p.socketFor) == 0 {
		p.socketFor = []string{"npm", "python"}
	}
	p.blocking = []string{"critical"}
	if chosen := member(install, "block_severities"); chosen != nil {
		p.blocking = nil
		for _, word := range words(chosen) {
			p.blocking = append(p.blocking, moderate(strings.ToLower(word)))
		}
		if _, ok := chosen.([]any); !ok {
			// One word in place of a list: the operator wants more blocked, not
			// less.
			p.blocking = []string{"critical", moderate(strings.ToLower(text(chosen)))}
		}
	}
	a.policy = p
	return p
}

// words are the strings of a list.
func words(value any) []string {
	var out []string
	for _, item := range list(value) {
		switch item := item.(type) {
		case string:
			out = append(out, item)
		case json.Number:
			out = append(out, item.String())
		}
	}
	return out
}

var shortNumber = regexp.MustCompile(`\A[0-9]{1,4}\z`)

// days is a small whole number, or the default.
func days(value any, byDefault int) int {
	written := text(value)
	if number, ok := value.(json.Number); ok {
		written = number.String()
	}
	if !shortNumber.MatchString(written) {
		return byDefault
	}
	n, _ := strconv.Atoi(written)
	return n
}

// cooldown is how many days a release must have been public, and whether the
// fix of an advisory waits too. A number of days safe cannot honour is not
// capped: refused is its text.
func (p *policy) cooldown() (days int, enforce bool, refused string) {
	enforce = member(p.install, "cooldown_security_fix") == "enforce"
	days = 3
	value := member(p.install, "cooldown_days")
	written := ""
	switch value := value.(type) {
	case json.Number:
		number, err := value.Float64()
		switch {
		case err == nil && (number < 0 || number != math.Floor(number)):
			return days, enforce, ""
		case err != nil || number > projectlane.MaxCooldownDays:
			return 0, enforce, clip(value.String())
		}
		return int(number), enforce, ""
	case string:
		written = value
	}
	if !digits.MatchString(written) {
		return days, enforce, ""
	}
	significant := strings.TrimLeft(written, "0")
	if n, err := strconv.Atoi("0" + significant); err == nil && n <= projectlane.MaxCooldownDays {
		return n, enforce, ""
	}
	return 0, enforce, clip(written)
}

func clip(value string) string { return value[:min(len(value), 40)] }

// trusts reports whether public advisory data can speak for what a source
// serves: the ecosystem's own registry, or one the operator listed.
func (p *policy) trusts(source, ecosystem string) bool {
	source = strings.TrimSuffix(source, "/")
	// Only at a border of the address: a prefix alone would also accept
	// https://pypi.org.evil.example and https://pypi.org@evil.example.
	under := func(origin string) bool { return source == origin || strings.HasPrefix(source, origin+"/") }
	switch {
	case ecosystem == "npm" && source == publicNpm, ecosystem == "python" && under("https://pypi.org"):
		return true
	}
	return slices.ContainsFunc(p.trusted, func(origin string) bool {
		origin = strings.TrimSuffix(origin, "/")
		return origin != "" && under(origin)
	})
}
