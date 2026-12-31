package packagist

import (
	"cmp"
	"strconv"
	"strings"
)

const (
	maxConstraintLen = 4096
	maxDigitRunLen   = 18
)

type compareOp uint8

const (
	opEQ compareOp = iota
	opGT
	opGE
	opLT
	opLE
)

// stableRelease is a Composer numeric stable release normalized to four numeric
// components (1.2 -> [1, 2, 0, 0]), matching Composer's VersionParser padding.
type stableRelease struct {
	nums [4]uint64
}

// boundVersion is a Composer constraint bound with 1-4 numeric components and
// an optional -alpha, -beta, or -RC pre-release suffix.
type boundVersion struct {
	nums [4]uint64
	pre  bool
}

type comparator struct {
	op    compareOp
	bound boundVersion
}

// constraint is a disjunction (OR) of conjunctions (AND) of comparators.
type constraint struct {
	branches [][]comparator
}

// parseStableRelease parses a numeric stable Composer release with optional
// lowercase v prefix and 1-4 numeric components. Pre-releases, dev branches,
// build metadata, and non-numeric tokens are rejected.
func parseStableRelease(raw string) (stableRelease, bool) {
	if raw == "" {
		return stableRelease{}, false
	}
	s := strings.TrimPrefix(raw, "v")
	nums, ok := parseNumericComponents(s)
	if !ok {
		return stableRelease{}, false
	}
	return stableRelease{nums: nums}, true
}

// parseConstraint parses the supported simple Composer interval subset:
//   - OR branches separated by single | or double ||
//   - AND comparators separated by commas or spaces before an operator
//   - operators >, >=, <, <=, =, ==, or bare equality
//   - bounds of 1-4 numeric components (optional lowercase v) with optional
//     -alpha, -beta, or -RC pre-release suffix (e.g. -alpha1, -beta.1, -RC1)
//
// Any other Composer syntax (caret, tilde, wildcard, !=, hyphen ranges,
// stability flags, dev/patch/build suffixes) is rejected.
func parseConstraint(expr string) (constraint, bool) {
	if expr == "" || len(expr) > maxConstraintLen {
		return constraint{}, false
	}
	for i := 0; i < len(expr); i++ {
		if expr[i] < 0x20 || expr[i] >= 0x7f {
			return constraint{}, false
		}
	}
	rawBranches, ok := splitOR(expr)
	if !ok {
		return constraint{}, false
	}
	branches := make([][]comparator, 0, len(rawBranches))
	for _, rawBranch := range rawBranches {
		parts := strings.Split(rawBranch, ",")
		conj := make([]comparator, 0, len(parts))
		for _, part := range parts {
			token := strings.Trim(part, " ")
			if token == "" {
				return constraint{}, false
			}
			// A space can separate an operator from its bound. Split
			// only before the next explicit comparator, preserving
			// malformed bounds and hyphen ranges for rejection.
			start := 0
			for i := 1; i <= len(token); i++ {
				if i != len(token) && (token[i-1] != ' ' || !strings.ContainsRune("<>=", rune(token[i]))) {
					continue
				}
				c, ok := parseComparator(strings.TrimSpace(token[start:i]))
				if !ok {
					return constraint{}, false
				}
				conj = append(conj, c)
				start = i
			}
		}
		branches = append(branches, conj)
	}
	return constraint{branches: branches}, true
}

func splitOR(expr string) ([]string, bool) {
	var branches []string
	start := 0
	for i := 0; i < len(expr); {
		if expr[i] != '|' {
			i++
			continue
		}
		run := 1
		for i+run < len(expr) && expr[i+run] == '|' {
			run++
		}
		if run > 2 {
			return nil, false
		}
		branch := strings.Trim(expr[start:i], " ")
		if branch == "" {
			return nil, false
		}
		branches = append(branches, branch)
		i += run
		start = i
	}
	tail := strings.Trim(expr[start:], " ")
	if tail == "" {
		return nil, false
	}
	branches = append(branches, tail)
	return branches, true
}

func parseComparator(token string) (comparator, bool) {
	var op compareOp
	var rest string
	switch {
	case strings.HasPrefix(token, ">="):
		op, rest = opGE, token[2:]
	case strings.HasPrefix(token, "<="):
		op, rest = opLE, token[2:]
	case strings.HasPrefix(token, "=="):
		op, rest = opEQ, token[2:]
	case strings.HasPrefix(token, ">"):
		op, rest = opGT, token[1:]
	case strings.HasPrefix(token, "<"):
		op, rest = opLT, token[1:]
	case strings.HasPrefix(token, "="):
		op, rest = opEQ, token[1:]
	default:
		op, rest = opEQ, token
	}
	rest = strings.TrimLeft(rest, " ")
	bound, ok := parseBound(rest)
	if !ok {
		return comparator{}, false
	}
	return comparator{op: op, bound: bound}, true
}

func parseBound(raw string) (boundVersion, bool) {
	if raw == "" {
		return boundVersion{}, false
	}
	s := strings.TrimPrefix(raw, "v")
	numPart, prePart, hasPre := strings.Cut(s, "-")
	nums, ok := parseNumericComponents(numPart)
	if !ok {
		return boundVersion{}, false
	}
	if !hasPre {
		return boundVersion{nums: nums}, true
	}
	if !validPreReleaseSuffix(prePart) {
		return boundVersion{}, false
	}
	return boundVersion{nums: nums, pre: true}, true
}

func parseNumericComponents(s string) ([4]uint64, bool) {
	var nums [4]uint64
	if s == "" {
		return nums, false
	}
	parts := strings.Split(s, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return nums, false
	}
	for i, p := range parts {
		if len(p) == 0 || len(p) > maxDigitRunLen {
			return nums, false
		}
		for j := 0; j < len(p); j++ {
			if p[j] < '0' || p[j] > '9' {
				return nums, false
			}
		}
		v, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			return nums, false
		}
		nums[i] = v
	}
	return nums, true
}

// validPreReleaseSuffix accepts Composer alpha, beta, and RC pre-release
// suffixes with optional numeric identifiers (e.g. alpha, alpha1, beta.1, RC1,
// rc.1), and rejects dev, patch/pl/p, stable, build metadata, or other tags.
func validPreReleaseSuffix(suffix string) bool {
	lower := strings.ToLower(suffix)
	var rest string
	switch {
	case strings.HasPrefix(lower, "alpha"):
		rest = lower[len("alpha"):]
	case strings.HasPrefix(lower, "beta"):
		rest = lower[len("beta"):]
	case strings.HasPrefix(lower, "rc"):
		rest = lower[len("rc"):]
	default:
		return false
	}
	if rest == "" {
		return true
	}
	if rest[0] == '.' || rest[0] == '-' {
		rest = rest[1:]
		if rest == "" {
			return false
		}
	}
	// Remaining characters must be one or more digit runs separated by single
	// '.' or '-'.
	runLen := 0
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if c >= '0' && c <= '9' {
			runLen++
			if runLen > maxDigitRunLen {
				return false
			}
			continue
		}
		if (c == '.' || c == '-') && runLen > 0 {
			runLen = 0
			continue
		}
		return false
	}
	return runLen > 0
}

func (c constraint) matches(release stableRelease) bool {
	for _, branch := range c.branches {
		allMatch := true
		for _, comp := range branch {
			if !comp.matches(release) {
				allMatch = false
				break
			}
		}
		if allMatch {
			return true
		}
	}
	return false
}

func (c comparator) matches(release stableRelease) bool {
	ord := compareStableToBound(release, c.bound)
	switch c.op {
	case opEQ:
		return ord == 0
	case opGT:
		return ord > 0
	case opGE:
		return ord >= 0
	case opLT:
		return ord < 0
	case opLE:
		return ord <= 0
	default:
		return false
	}
}

// compareStableToBound compares a stable numeric Composer release against a
// constraint bound. Because every release evaluated here is stable, it is
// strictly greater than any pre-release bound with the same 4-component tuple.
func compareStableToBound(release stableRelease, bound boundVersion) int {
	for i := range 4 {
		if d := cmp.Compare(release.nums[i], bound.nums[i]); d != 0 {
			return d
		}
	}
	if bound.pre {
		return 1
	}
	return 0
}
