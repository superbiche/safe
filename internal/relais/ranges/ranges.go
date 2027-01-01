// Package ranges answers whether one stable version satisfies one dependency
// constraint, for a small subset of the Composer and npm grammars. It works
// offline on the text it receives. Whatever it does not read exactly is
// reported as not understood, never approximated, and no answer authorizes an
// install.
//
// Both ecosystems accept exact versions, ^, ~, >, >=, <, <=, trailing
// wildcards, a lone star, comparators joined with spaces, and || unions.
// Composer also accepts commas and single | unions. Hyphen ranges, exclusions,
// prereleases, stability flags, build metadata, aliases, branches, tags, URLs,
// numbers with leading zeros and empty constraints are not understood.
package ranges

import (
	"cmp"
	"strconv"
	"strings"
)

const (
	composer = "composer"
	npm      = "npm"

	maxExpression = 4096
	// Composer reads a longer first number as a date, or refuses it.
	maxComposerMajorDigits = 5
	// Every number of this many digits fits PHP's integers, one more included.
	maxDigits = 18
	// npm refuses a number above JavaScript's largest safe integer.
	maxNpmNumber = 1<<53 - 1
)

// A tuple is a version padded with zeros. npm leaves the fourth number at zero.
type tuple [4]uint64

func (t tuple) compare(u tuple) int {
	for i := range t {
		if c := cmp.Compare(t[i], u[i]); c != 0 {
			return c
		}
	}
	return 0
}

// An operand is the version part of a comparator. given counts the numbers
// written before any wildcard.
type operand struct {
	nums  tuple
	given int
	wild  bool
}

// A term is one comparator as written. Its operator can be empty.
type term struct{ op, text string }

// A bound is one primitive comparison.
type bound struct {
	op string
	at tuple
}

// Stable reports whether version is a numeric stable release. npm requires
// x.y.z. Composer takes one to four numbers and an optional v prefix.
func Stable(eco, version string) bool {
	_, ok := parseExact(eco, version)
	return ok
}

// Match reports whether version satisfies expression. understood is false when
// the version or any part of the expression, each OR arm included, is outside
// the supported subset. matches is then false and means nothing.
func Match(eco, expression, version string) (matches, understood bool) {
	release, ok := parseExact(eco, version)
	if !ok {
		return false, false
	}
	arms, ok := split(eco, expression)
	if !ok {
		return false, false
	}
	for _, arm := range arms {
		all := true
		for _, t := range arm {
			bounds, ok := t.bounds(eco)
			if !ok {
				return false, false
			}
			for _, b := range bounds {
				all = all && b.admits(release)
			}
		}
		matches = matches || all
	}
	return matches, true
}

// Pin returns the version that expression pins, as written without its
// equality operator. ok is false for anything that is not one exact stable
// version, such as npm's 1.2, which is a range.
func Pin(eco, expression string) (exact string, ok bool) {
	arms, ok := split(eco, expression)
	if !ok || len(arms) != 1 || len(arms[0]) != 1 {
		return "", false
	}
	t := arms[0][0]
	if !isEquality(t.op) || !Stable(eco, t.text) {
		return "", false
	}
	return t.text, true
}

// split cuts an expression into OR arms of AND terms. It refuses empty arms and
// empty terms. The text of the terms is still to be checked.
func split(eco, expression string) ([][]term, bool) {
	if len(expression) > maxExpression {
		return nil, false
	}
	for i := range len(expression) {
		if expression[i] < ' ' || expression[i] > '~' {
			return nil, false
		}
	}
	separator := "||"
	if eco == composer {
		// A run of three bars or more leaves an empty arm.
		expression = strings.ReplaceAll(expression, "||", "|")
		separator = "|"
	}
	var arms [][]term
	for text := range strings.SplitSeq(expression, separator) {
		groups := []string{text}
		if eco == composer {
			groups = strings.Split(text, ",")
		}
		var arm []term
		for _, group := range groups {
			terms, ok := splitTerms(eco, group)
			if !ok {
				return nil, false
			}
			arm = append(arm, terms...)
		}
		arms = append(arms, arm)
	}
	return arms, true
}

// splitTerms reads terms separated by spaces. A comparison operator can have
// spaces before its version.
func splitTerms(eco, group string) ([]term, bool) {
	words := strings.Fields(group)
	var terms []term
	for i := 0; i < len(words); i++ {
		op, text := cutOperator(eco, words[i])
		if text == "" {
			i++
			if op == "^" || op == "~" || i == len(words) {
				return nil, false
			}
			text = words[i]
		}
		terms = append(terms, term{op, text})
	}
	return terms, len(terms) > 0
}

func cutOperator(eco, word string) (op, text string) {
	for _, op := range []string{">=", "<=", "==", ">", "<", "=", "^", "~"} {
		if op == "==" && eco != composer {
			continue
		}
		if text, ok := strings.CutPrefix(word, op); ok {
			return op, text
		}
	}
	return "", word
}

func isEquality(op string) bool { return op == "" || op == "=" || op == "==" }

func isWildcard(text string) bool { return text == "*" || text == "x" || text == "X" }

// bounds expands a term to primitive comparisons that must all hold.
func (t term) bounds(eco string) ([]bound, bool) {
	if isWildcard(t.text) {
		return nil, t.op == ""
	}
	o, ok := parseOperand(eco, t.text)
	if !ok || o.wild && eco == composer && t.op != "" {
		return nil, false
	}
	// A partial version is a range for npm. Composer pads it with zeros.
	partial := o.wild || eco == npm && o.given < 3
	switch {
	case t.op == "^":
		// The first number that is not zero is fixed. When all are zero, the
		// last one written is, and never one after the third.
		at := 0
		for at < min(o.given, 3)-1 && o.nums[at] == 0 {
			at++
		}
		return o.upTo(eco, at)
	case t.op == "~" && eco == composer:
		return o.upTo(eco, max(o.given-2, 0))
	case t.op == "~":
		return o.upTo(eco, min(o.given-1, 1))
	case isEquality(t.op) && partial:
		return o.upTo(eco, o.given-1)
	case isEquality(t.op):
		return []bound{{"=", o.nums}}, true
	case t.op == ">" && partial:
		next, ok := o.next(eco, o.given-1)
		return []bound{{">=", next}}, ok
	case t.op == "<=" && partial:
		next, ok := o.next(eco, o.given-1)
		return []bound{{"<", next}}, ok
	}
	return []bound{{t.op, o.nums}}, true
}

// upTo spans from the operand to the next version at position at, excluded.
func (o operand) upTo(eco string, at int) ([]bound, bool) {
	next, ok := o.next(eco, at)
	return []bound{{">=", o.nums}, {"<", next}}, ok
}

// next adds one to the number at position at and clears those after it. npm
// refuses a range when the result is above its largest number.
func (o operand) next(eco string, at int) (tuple, bool) {
	var next tuple
	copy(next[:], o.nums[:at+1])
	next[at]++
	return next, eco != npm || next[at] <= maxNpmNumber
}

func (b bound) admits(release tuple) bool {
	c := release.compare(b.at)
	switch b.op {
	case ">=":
		return c >= 0
	case ">":
		return c > 0
	case "<=":
		return c <= 0
	case "<":
		return c < 0
	case "=":
		return c == 0
	}
	return false
}

// parseExact reads a complete stable version.
func parseExact(eco, text string) (tuple, bool) {
	o, ok := parseOperand(eco, text)
	return o.nums, ok && !o.wild && (eco == composer || o.given == 3)
}

// parseOperand reads numbers separated by dots, with wildcards only after them.
func parseOperand(eco, text string) (operand, bool) {
	width := 0
	switch eco {
	case composer:
		width = 4
		text = strings.TrimPrefix(text, "v")
	case npm:
		width = 3
	}
	parts := strings.SplitN(text, ".", width+1)
	if len(parts) > width {
		return operand{}, false
	}
	var o operand
	for i, part := range parts {
		if isWildcard(part) && i > 0 {
			o.wild = true
			continue
		}
		number, ok := parseNumber(part)
		if !ok || o.wild || eco == npm && number > maxNpmNumber ||
			eco == composer && i == 0 && len(part) > maxComposerMajorDigits {
			return operand{}, false
		}
		o.nums[i] = number
		o.given++
	}
	return o, true
}

func parseNumber(text string) (uint64, bool) {
	if text == "" || len(text) > maxDigits || len(text) > 1 && text[0] == '0' {
		return 0, false
	}
	for i := range len(text) {
		if text[i] < '0' || text[i] > '9' {
			return 0, false
		}
	}
	number, err := strconv.ParseUint(text, 10, 64)
	return number, err == nil
}
