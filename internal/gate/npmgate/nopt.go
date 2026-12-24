package npmgate

import (
	"regexp"
	"strings"
)

// Reading is nopt's reading of an argument vector, as npm parses it (its
// types and shorthands, no unknown or invalid handler), with what the gate
// needs to know about how it got there.
type Reading struct {
	// Remain are the positional arguments, in order; RemainAt the 1-based
	// position of each in the vector (0 when no argument of the vector is it).
	Remain   []string
	RemainAt []int
	// Loose are the values that came from an `=` form and were not consumed
	// by their option.
	Loose []string
	// Unknown are the `=` forms whose option name is not an exact one (an
	// unknown name, or an abbreviation).
	Unknown []Unknown
	// Negated are `--no-` forms of an option that takes a value, written with
	// an `=`.
	Negated []string
	// Cluster are the shorthands whose expansion leaves a word over or hands
	// one option to another.
	Cluster []string
	// Unstable are the interpreted options whose value npm would trim, drop or
	// replace, and "global mode" when two settings of it disagree.
	Unstable []string
	// Seen holds the options set, after expansion and abbreviation.
	Seen map[string]bool
	// Global is npm's global mode as the gate takes it: --global only. npm
	// 8.1.0 does not act on --location=global and the others do, so the
	// location never decides it: LocationGlobal says it is set, and the gate
	// refuses it.
	Global, LocationGlobal bool
	// NegatedWord are the negated options of a type that takes a value that
	// are followed by a word.
	NegatedWord []string
	// ScriptWiden are the options, as they may be shown, that widen the
	// operator's script policy.
	ScriptWiden []string
	// IgnoreScripts is the last value of --ignore-scripts: "", "0" or "1".
	IgnoreScripts                           string
	Usage, DryRun, AllowScriptsPending, All bool
	// PackageLockOnly is the last value of --package-lock-only.
	PackageLockOnly bool
	// Location is the last value of --location, "" when none is one of npm's.
	Location string
	// Prefix is the value of the last --prefix.
	Prefix string
}

// An Unknown is an `=` form whose option the gate does not know exactly.
type Unknown struct {
	Arg    string
	At     int // its 1-based position in the vector
	Abbrev bool
}

var (
	terminator    = regexp.MustCompile(`^-{2,}$`)
	dashesWord    = regexp.MustCompile(`^-{2,}[^-]`)
	dashWord      = regexp.MustCompile(`^-[^-]`)
	flagLike      = regexp.MustCompile(`^-{1,2}[^-]+`)
	numberDecimal = regexp.MustCompile(`^[+-]?(Infinity|[0-9]+\.?[0-9]*([eE][+-]?[0-9]+)?|\.[0-9]+([eE][+-]?[0-9]+)?)$`)
	numberRadix   = regexp.MustCompile(`^0([xX][0-9a-fA-F]+|[oO][0-7]+|[bB][01]+)$`)
)

// IsTerminator reports whether nopt takes the argument for the option
// terminator: two dashes or more.
func IsTerminator(arg string) bool { return terminator.MatchString(arg) }

const spaces = " \t\n\v\f\r"

func padded(s string) bool {
	return s != "" && (strings.ContainsAny(s[:1], spaces) || strings.ContainsAny(s[len(s)-1:], spaces))
}

// numeric is npm's Number test (JavaScript isNaN of Number()).
func numeric(s string) bool {
	v := strings.Trim(s, spaces)
	return numberDecimal.MatchString(v) || numberRadix.MatchString(v)
}

// Parse reads args as nopt does, with the shipped snapshot.
func Parse(args []string) Reading { return shipped.Parse(args, false) }

// Parse reads args as nopt does. With exactOnly an abbreviated option or
// shorthand name is read as an unknown one.
func (t *Table) Parse(args []string, exactOnly bool) Reading {
	r := Reading{Seen: map[string]bool{}}
	// what each word is: 0 a word of the vector or of an expansion, 1 the
	// value of an `=` form, 2 consumed by the option before it
	na := append([]string(nil), args...)
	ne := make([]int, len(na))
	ng := make([]int, len(na)) // the shorthand group a word comes from
	nat := make([]int, len(na))
	for i := range nat {
		nat[i] = i + 1
	}
	gsrc := map[int]string{}
	gctr := 0
	var gmodes []bool
	gval, lval := -1, ""
	splice := func(i int, words []string, e, g, at []int) {
		na = append(na[:i:i], append(words, na[i+1:]...)...)
		ne = append(ne[:i:i], append(e, ne[i+1:]...)...)
		ng = append(ng[:i:i], append(g, ng[i+1:]...)...)
		nat = append(nat[:i:i], append(at, nat[i+1:]...)...)
	}
	for i := 0; i < len(na); {
		arg := na[i]
		if ne[i] == 1 {
			r.Loose = append(r.Loose, arg)
		}
		if IsTerminator(arg) {
			r.Remain = append(r.Remain, na[i+1:]...)
			r.RemainAt = append(r.RemainAt, nat[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || len(arg) < 2 {
			// a word a shorthand's expansion leaves as an argument: `-Cd` is
			// --prefix --loglevel info
			if ng[i] > 0 {
				r.Cluster = append(r.Cluster, gsrc[ng[i]])
			}
			r.Remain = append(r.Remain, arg)
			r.RemainAt = append(r.RemainAt, nat[i])
			i++
			continue
		}
		orig, at := arg, nat[i]
		hadEq := false
		if name, value, found := strings.Cut(arg, "="); found {
			hadEq, arg = true, name
			splice(i, []string{name, value}, []int{0, 1}, []int{ng[i], 0}, []int{at, at})
		}
		if exp, groups, ok := t.resolveShort(arg, exactOnly); ok {
			e, g, a := make([]int, len(exp)), make([]int, len(exp)), make([]int, len(exp))
			base := gctr
			for n := range exp {
				g[n] = base + groups[n]
				if g[n] > gctr {
					gctr = g[n]
				}
				gsrc[g[n]] = orig
			}
			splice(i, append([]string(nil), exp...), e, g, a)
			// nopt re-reads the expansion's first word unless the shorthand
			// expanded to itself
			if len(exp) == 0 || arg != exp[0] {
				continue
			}
		}
		name := strings.TrimLeft(arg, "-")
		no := -1
		for len(name) >= 3 && strings.EqualFold(name[:3], "no-") {
			if no == 1 {
				no = 0
			} else {
				no = 1
			}
			name = name[3:]
		}
		abbreviated := false
		if full, exact, prefixed, ok := t.abbrev(name, false, exactOnly); ok {
			abbreviated = !exact
			name = full
		} else if prefixed > 0 {
			abbreviated = true
		}
		opt, known := option{}, false
		if nameChars(name, false) {
			opt, known = t.options[name]
			if opt.absent {
				known = false
			}
		}
		if known {
			r.Seen[name] = true
		}
		laSet, la := i+1 < len(na), ""
		if laSet {
			la = na[i+1]
		}
		isBool := no >= 0 || known && opt.has('B') || !known && !hadEq || known && laSet && la == "false" && opt.has('A')
		// (a name with a `:`, a `/` or an `@` is a scoped or nerf-darted
		// config key such as @scope:registry or //host/:_authToken: no npm
		// defines a type for those, and nopt always gives them their value)
		if hadEq && !strings.ContainsAny(name, ":/@") && (!known || abbreviated) {
			r.Unknown = append(r.Unknown, Unknown{Arg: orig, At: at, Abbrev: abbreviated})
		}
		// `--no-package=evil`: nopt reads the value as the option's, so `npm
		// exec --no-package=evil` fetches evil under a name no scanner looks
		// for. It means nothing a caller needs.
		if known && hadEq && no >= 0 && !opt.has('B') {
			r.Negated = append(r.Negated, orig)
		}
		consume := false
		if isBool {
			val := no != 1
			switch {
			case laSet && (la == "true" || la == "false"):
				val = (la == "true") != (no == 1)
				consume = true
			case laSet && known && opt.has('Y') && la != "":
				// nopt's order: a listed literal, null, a number, a string
				consume = opt.literal(la) ||
					la == "null" && opt.has('A') ||
					!dashesWord.MatchString(la) && opt.has('N') && numeric(la) ||
					!dashWord.MatchString(la) && opt.has('T')
			}
			if consume {
				ne[i+1] = 2
				if ng[i+1] > 0 && ng[i+1] != ng[i] {
					r.Cluster = append(r.Cluster, gsrc[ng[i+1]])
				}
			}
			// A negated option whose plain form takes a value, followed by a
			// word: nopt gives the word to the option or leaves it an argument
			// by the option's type, which differs between versions and
			// machines. An option that is Boolean with only fixed literals
			// (`color`) takes its word the same way everywhere.
			if known && no >= 0 && (!opt.has('B') || opt.has('T') || opt.has('N')) && laSet && la != "" && la != "true" && la != "false" &&
				(consume || !strings.HasPrefix(la, "-")) {
				r.NegatedWord = append(r.NegatedWord, orig)
			}
			if name == "global" {
				gval = btoi(val)
				gmodes = append(gmodes, val)
			}
			if name == "location" {
				// `--no-location global`: a listed literal after a negated
				// option is the option's value
				if consume && (la == "global" || la == "user" || la == "project") {
					lval = la
					if la == "global" {
						r.LocationGlobal = true
					} else {
						gmodes = append(gmodes, false)
					}
				} else {
					r.Unstable = append(r.Unstable, name)
				}
			}
			switch name {
			case "ignore-scripts":
				r.IgnoreScripts = map[bool]string{true: "1", false: "0"}[val]
				if !val {
					if !hadEq && consume && la == "false" && no != 1 {
						r.ScriptWiden = append(r.ScriptWiden, ShowName(orig)+" false")
					} else {
						r.ScriptWiden = append(r.ScriptWiden, ShowName(orig))
					}
				}
			case "allow-scripts", "strict-allow-scripts", "dangerously-allow-all-scripts":
				r.ScriptWiden = append(r.ScriptWiden, ShowName(orig))
			case "usage":
				r.Usage = val
			case "dry-run":
				r.DryRun = val
			case "allow-scripts-pending":
				r.AllowScriptsPending = val
			case "all":
				r.All = val
			case "package-lock-only":
				r.PackageLockOnly = val
			}
			i += 1 + btoi(consume)
			continue
		}
		consume = laSet
		if known && opt.has('S') && !opt.has('Y') && laSet && flagLike.MatchString(la) {
			consume = false
		}
		if consume && IsTerminator(la) {
			consume = false
		}
		// the options the gate interprets: a value npm would trim, drop or
		// replace is not one the gate can read as npm does
		switch name {
		case "location", "package", "call", "prefix", "registry", "workspace":
			if !consume || la == "" || padded(la) ||
				name == "location" && la != "global" && la != "user" && la != "project" {
				r.Unstable = append(r.Unstable, name)
			}
		}
		if name == "allow-scripts" {
			r.ScriptWiden = append(r.ScriptWiden, ShowName(orig))
		}
		if consume {
			ne[i+1] = 2
			// an option a shorthand expanded to taking another shorthand's
			// option as its value (`-Cq`: --prefix --loglevel)
			if ng[i+1] > 0 && ng[i+1] != ng[i] {
				r.Cluster = append(r.Cluster, gsrc[ng[i+1]])
			}
			switch name {
			case "location":
				lval = la
				if la == "global" {
					r.LocationGlobal = true
				} else {
					gmodes = append(gmodes, false)
				}
			case "prefix":
				r.Prefix = la
			}
		} else if name == "location" {
			gmodes = append(gmodes, false)
		}
		i += 1 + btoi(consume)
	}
	// two settings of global mode that disagree: npm keeps the last valid
	// one, the gate does not guess which
	on, off := false, false
	for _, m := range gmodes {
		on, off = on || m, off || !m
	}
	if on && off {
		r.Unstable = append(r.Unstable, "global mode")
	}
	r.Global = gval == 1
	if lval == "global" || lval == "user" || lval == "project" {
		r.Location = lval
	}
	if lval == "global" {
		r.LocationGlobal = true
	}
	return r
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// CommandWord is the command npm takes from args: its first positional
// argument ("" when there is none).
func (r Reading) CommandWord() string {
	if len(r.Remain) == 0 {
		return ""
	}
	return r.Remain[0]
}

var showable = regexp.MustCompile(`^[A-Za-z0-9_.@:/?-]+$`)

// ShowName is what a refusal may print of an option: its name, never the
// value.
func ShowName(arg string) string {
	name, _, _ := strings.Cut(arg, "=")
	name = Clean(name)
	if !showable.MatchString(name) {
		return "<option>"
	}
	return name
}
