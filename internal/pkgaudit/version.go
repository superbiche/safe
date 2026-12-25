package pkgaudit

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// strictSemver is the full SemVer 2.0.0 grammar. A loose form is refused: npm,
// cargo and composer read it as something else than a version. Every pattern of
// this package ends with \z: a value with a line break after it is not the
// value the package manager gets.
var (
	strictSemver = regexp.MustCompile(`\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?\z`)
	pep440       = regexp.MustCompile(`\A[0-9]+(\.[0-9]+)*((a|b|rc)[0-9]+)?(\.post[0-9]+)?(\.dev[0-9]+)?(\+[0-9A-Za-z]+([._-][0-9A-Za-z]+)*)?\z`)
	dotted       = regexp.MustCompile(`\Av?[0-9]+(\.[0-9]+)+\z`)
	digits       = regexp.MustCompile(`\A[0-9]+\z`)
	strictNumber = regexp.MustCompile(`\A(0|[1-9][0-9]*)\z`)
)

// exactVersion reports whether a version names one release of its ecosystem.
func exactVersion(ecosystem, version string) bool {
	bare := strings.TrimPrefix(version, "v")
	switch ecosystem {
	case "npm":
		// npm measures its 256 characters before it drops the "v".
		return len(version) <= 256 && strictSemver.MatchString(bare) && npmNumbers(bare)
	case "rust", "php":
		return strictSemver.MatchString(bare)
	case "python":
		// A local segment (+cu128) is a part of the identity: only the index
		// that ships that build has it.
		return pep440.MatchString(version)
	case "go":
		return bare != version && strictSemver.MatchString(bare)
	}
	return dotted.MatchString(version)
}

// npmNumbers refuses a version with a number npm cannot hold: npm takes such
// a text for a dist-tag.
func npmNumbers(version string) bool {
	core, _, _ := strings.Cut(version, "+")
	core, _, _ = strings.Cut(core, "-")
	for part := range strings.SplitSeq(core, ".") {
		if len(part) > 16 || len(part) == 16 && part > "9007199254740991" {
			return false
		}
	}
	return true
}

// A precedence is a version ready to compare. Build metadata has none. A core
// number that is not one ranks below every valid version, so malformed data of
// a registry is never the highest.
type precedence struct {
	core    [3]string
	pre     []string
	release bool
}

const malformed = "-"

func parseVersion(version string) precedence {
	if len(version) > 0 && (version[0] == 'v' || version[0] == 'V') {
		version = version[1:]
	}
	version, _, _ = strings.Cut(version, "+")
	core, pre, hasPre := strings.Cut(version, "-")
	p := precedence{core: [3]string{"0", "0", "0"}, release: !hasPre}
	for i, part := range strings.SplitN(core, ".", 4) {
		if i == 3 {
			break
		}
		if !strictNumber.MatchString(part) {
			part = malformed
		}
		p.core[i] = part
	}
	if hasPre {
		p.pre = strings.Split(pre, ".")
	}
	return p
}

// compareNumbers compares two numbers without leading zeros, of any length.
func compareNumbers(a, b string) int {
	if a == malformed || b == malformed {
		return cmp.Compare(toInt(b == malformed), toInt(a == malformed))
	}
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
}

func toInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (p precedence) compare(q precedence) int {
	for i := range p.core {
		if c := compareNumbers(p.core[i], q.core[i]); c != 0 {
			return c
		}
	}
	if p.release != q.release {
		return cmp.Compare(toInt(p.release), toInt(q.release))
	}
	return slices.CompareFunc(p.pre, q.pre, func(a, b string) int {
		aNumber, bNumber := strictNumber.MatchString(a), strictNumber.MatchString(b)
		switch {
		case aNumber && bNumber:
			return compareNumbers(a, b)
		case aNumber != bNumber:
			return cmp.Compare(toInt(bNumber), toInt(aNumber))
		}
		return strings.Compare(a, b)
	})
}

// compareVersions orders two versions as SemVer does.
func compareVersions(a, b string) int { return parseVersion(a).compare(parseVersion(b)) }

// A bound is one comparator of an npm range.
type bound struct{ op, version string }

func (b bound) admits(version string) bool {
	c := compareVersions(version, b.version)
	switch b.op {
	case ">=":
		return c >= 0
	case ">":
		return c > 0
	case "<=":
		return c <= 0
	case "<":
		return c < 0
	}
	return c == 0
}

// npmRange reads an npm range as bounds that must all hold. It refuses what it
// cannot express exactly: alternatives, and anything that is not a range. The
// caller then has no version, never a guess.
func npmRange(text string) ([]bound, bool) {
	text = strings.TrimSpace(text)
	switch text {
	case "", "*", "x", "X", "latest":
		return nil, true
	}
	if strings.Contains(text, "||") || strings.Contains(text, ":") || strings.HasPrefix(text, "git+") {
		return nil, false
	}
	if low, high, ok := strings.Cut(text, " - "); ok {
		from, okFrom := comparator(">=" + low)
		to, okTo := comparator("<=" + high)
		return append(from, to...), okFrom && okTo
	}
	var all []bound
	for token := range strings.FieldsSeq(text) {
		bounds, ok := comparator(token)
		if !ok {
			return nil, false
		}
		all = append(all, bounds...)
	}
	return all, true
}

// comparator reads one word of a range: ^1.2.3, ~1.2, >=1.0.0, 1.x, 2.
func comparator(token string) ([]bound, bool) {
	token = strings.TrimSpace(token)
	op := ""
	for _, prefix := range []string{">=", "<=", ">", "<", "=", "^", "~"} {
		if rest, ok := strings.CutPrefix(token, prefix); ok {
			op, token = prefix, rest
			break
		}
	}
	version := strings.TrimPrefix(strings.TrimSpace(token), "v")
	parts := strings.Split(version, ".")
	if len(parts) > 3 {
		return nil, false // a prerelease or a build of several words
	}
	wild := func(part string) bool { return part == "x" || part == "X" || part == "*" }
	// Wildcards may only trail the given numbers, never leave an empty slot
	// or a part after them.
	given := len(parts)
	for i, part := range parts {
		if wild(part) {
			if i == 0 {
				return nil, false
			}
			for _, rest := range parts[i+1:] {
				if !wild(rest) {
					return nil, false
				}
			}
			given = i
			break
		}
	}
	var n [3]int
	for i := range given {
		part := parts[i]
		if !strictNumber.MatchString(part) {
			return nil, false
		}
		value, err := strconv.Atoi(part)
		if err != nil || value > 9007199254740991 {
			return nil, false
		}
		n[i] = value
	}
	at := func(major, minor, patch int) string {
		return strconv.Itoa(major) + "." + strconv.Itoa(minor) + "." + strconv.Itoa(patch)
	}
	low := at(n[0], n[1], n[2])
	// next is the first version after what the given numbers cover.
	next := at(n[0]+1, 0, 0)
	if given > 1 {
		next = at(n[0], n[1]+1, 0)
	}
	switch op {
	case "", "=":
		if given == 3 {
			return []bound{{"=", low}}, true
		}
		return []bound{{">=", low}, {"<", next}}, true
	case ">=", "<":
		return []bound{{op, low}}, true
	case ">":
		if given == 3 {
			return []bound{{">", low}}, true
		}
		return []bound{{">=", next}}, true
	case "<=":
		if given == 3 {
			return []bound{{"<=", low}}, true
		}
		return []bound{{"<", next}}, true
	case "~":
		return []bound{{">=", low}, {"<", next}}, true
	}
	// A caret keeps the first number that is not zero.
	switch {
	case n[0] > 0 || given == 1:
		next = at(n[0]+1, 0, 0)
	case n[1] > 0 || given == 2:
		next = at(0, n[1]+1, 0)
	default:
		next = at(0, 0, n[2]+1)
	}
	return []bound{{">=", low}, {"<", next}}, true
}

// packument is what the registry's document says of a package's versions.
type packument struct {
	Tags     map[string]any
	Versions map[string]any
}

func (p packument) tag(name string) string {
	version, _ := p.Tags[name].(string)
	return version
}

// pick is the version npm selects in a range: the "latest" tag when it is in
// the range, else the highest release. Only strict versions take part: a
// registry can write anything as a key.
func (p packument) pick(bounds []bound) string {
	admitted := func(version string) bool {
		if !strictSemver.MatchString(version) || len(version) > 256 || !npmNumbers(version) {
			return false
		}
		if len(bounds) > 0 && strings.Contains(version, "-") {
			return false
		}
		return !slices.ContainsFunc(bounds, func(b bound) bool { return !b.admits(version) })
	}
	if latest := p.tag("latest"); admitted(latest) {
		if _, published := p.Versions[latest]; published {
			return latest
		}
	}
	best := ""
	for version := range p.Versions {
		if strings.Contains(version, "-") || !admitted(version) {
			continue
		}
		// Two versions that differ only by their build are equal: the text
		// decides, so the answer does not depend on the order of a map.
		if c := compareVersions(version, best); best == "" || c > 0 || c == 0 && version > best {
			best = version
		}
	}
	return best
}
