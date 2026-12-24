package npmgate

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// A Refusal is the one line the gate prints when it refuses an npm command
// by policy (exit 100).
type Refusal struct{ Line string }

func (r *Refusal) Error() string { return r.Line }

func refuse(format string, args ...any) *Refusal {
	return &Refusal{Line: fmt.Sprintf("safe: BLOCKED npm — "+format+"; details: safe explain", args...)}
}

// maxReadings is how many options of uncertain reading a command line may
// name: each is read every way, in every combination.
const maxReadings = 4

var envName = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// FrontDoor reads the vector as npm does whenever an argument before the
// terminator starts with a dash (nopt strips every leading dash: `--Cq` is
// the cluster -Cq), and refuses what the gate cannot read the same way:
//   - a value npm leaves as an argument, or re-reads as an option;
//   - `--no-` on an option that takes a value, written with an `=`;
//   - a shorthand cluster that leaves a word over or gives one option
//     another's flag as its value;
//   - a value of an option the gate interprets that is empty, padded, outside
//     its listed values or missing, and two settings of global mode that
//     disagree;
//   - an option whose name the gate does not know exactly written with an
//     `=`, when the command differs between the readings of its value, or is
//     one the gate audits;
//   - an option the npm versions the gate vouches for read differently, when
//     the readings disagree on a gated command.
func FrontDoor(args []string) *Refusal { return shipped.FrontDoor(args) }

// FrontDoor is the front door over this table.
func (t *Table) FrontDoor(args []string) *Refusal {
	dashed := false
	for _, arg := range args {
		if IsTerminator(arg) {
			break
		}
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			dashed = true
			break
		}
	}
	if !dashed {
		return nil
	}
	r := t.Parse(args, false)
	if len(r.Loose) > 0 {
		shown := "<option>"
		for _, arg := range args {
			if IsTerminator(arg) {
				break
			}
			if _, value, found := strings.Cut(arg, "="); found && strings.HasPrefix(arg, "-") && value == r.Loose[0] {
				shown = ShowName(arg)
				break
			}
		}
		return refuse("npm reads the value given to '%s=<value>' as a separate argument, not as the option's, which the gate cannot audit as written; to allow: write the option without the value (%s), and keep the word as its own argument if it is the command or an operand you meant, then retry", shown, shown)
	}
	if len(r.Cluster) > 0 {
		return refuse("the shorthand '%s' expands to options that npm reads together in a way the gate cannot audit (one option takes another's flag as its value, or a word is left over as an argument, which npm then installs or runs); to allow: write the options separately (for example '-C <dir> -q' instead of '-Cq'), then retry", ShowName(r.Cluster[0]))
	}
	if len(r.Negated) > 0 {
		shown := ShowName(r.Negated[0])
		return refuse("'%s=<value>' negates an option that takes a value and gives it one, which npm reads as the option's value under a name the gate does not audit; to allow: write the option without '--no-' (%s=<value>), then retry", shown, strings.Replace(shown, "--no-", "--", 1))
	}
	if len(r.Unstable) > 0 {
		shown := CleanControls(r.Unstable[0])
		if shown == "global mode" {
			return refuse("the command sets global mode twice and the settings disagree; npm keeps one of them under rules the gate does not emulate; to allow: set it once (-g or --global for global, --location=project|user otherwise), then retry")
		}
		return refuse("the value of '--%s' is empty, padded with white space, missing, or not one of its listed values, which npm trims, drops or replaces under rules the gate does not emulate; to allow: write the option with an exact value (--%s=<value>), then retry", shown, shown)
	}
	if len(r.Unknown) > 0 {
		if refusal := t.unknownReadings(args, r.Unknown); refusal != nil {
			return refusal
		}
	}
	return t.VariantCheck(args)
}

// decisive is what two readings of a command line must agree on: the command,
// with the initializer of init, whose further words belong to the program it
// runs, and every word of config. strict: the packages are what the gate
// audits, and an uncertain option refuses the command.
func decisive(r Reading) (words string, strict bool) {
	word := r.CommandWord()
	switch SubcommandClass(word) {
	case ClassNone:
		return fmt.Sprintf("%q", word), false
	case ClassInit:
		return fmt.Sprintf("%q", r.Remain[:min(len(r.Remain), 2)]), false
	case ClassConfig:
		return fmt.Sprintf("%q", r.Remain), false
	}
	return fmt.Sprintf("%q", word), true
}

// unknownReadings reads each `=` value of an option the gate does not know
// exactly both ways (the option's, or an argument): a later npm may define the
// name Boolean, and versions disagree about abbreviations. Every combination
// must give the same command, and it must not be a gated one.
func (t *Table) unknownReadings(args []string, unknown []Unknown) *Refusal {
	shown := ShowName(unknown[0].Arg)
	if len(unknown) > maxReadings {
		return refuse("the command has %d options whose names the gate does not know exactly (the first is '%s'); too many to read both ways; to allow: pass the settings in the environment (npm_config_<name>=<value>) or use the full names npm defines, then retry", len(unknown), shown)
	}
	ok, first := true, ""
	for mask := 0; mask < 1<<len(unknown) && ok; mask++ {
		var apart []string
		for i, arg := range args {
			hit := false
			for u, unk := range unknown {
				if unk.At == i+1 && arg == unk.Arg {
					hit = true
					if mask>>u&1 == 1 {
						name, value, _ := strings.Cut(arg, "=")
						apart = append(apart, name, value)
					} else {
						apart = append(apart, arg)
					}
					break
				}
			}
			if !hit {
				apart = append(apart, arg)
			}
		}
		// the readings are made with exact names only: the option is the one
		// written, never one of the names it abbreviates
		words, strict := decisive(t.Parse(apart, true))
		if mask == 0 {
			first = words
		}
		if words != first || strict {
			ok = false
		}
	}
	if ok {
		return nil
	}
	for _, unk := range unknown {
		if !unk.Abbrev {
			continue
		}
		// the full name, when exactly one option begins with the text
		text, _, _ := strings.Cut(unknown[0].Arg, "=")
		text = stripNo(strings.TrimLeft(text, "-"))
		way := "the option's full name with its value attached (--<name>=<value>)"
		if envName.MatchString(text) {
			var full []string
			for _, k := range t.optionNames() {
				if strings.HasPrefix(k, text) {
					full = append(full, k)
				}
			}
			if len(full) == 1 {
				way = "--" + full[0] + "=<value>"
			}
		}
		return refuse("the option '%s' is an abbreviation (or a name the gate does not know exactly), and the value after its '=' may be npm's argument or the option's depending on the npm version, with a command that differs or is one the gate audits; to allow: write %s, then retry", shown, way)
	}
	name, _, _ := strings.Cut(unknown[0].Arg, "=")
	name = strings.TrimLeft(name, "-")
	if envName.MatchString(name) {
		return refuse("the option '%s' is not one the gate knows, so the value after its '=' may be npm's argument or the option's, and the command differs or is one the gate audits; to allow: pass the setting in the environment instead (npm_config_%s=<value> npm …), which npm reads as the same configuration, or drop the option", shown, strings.ReplaceAll(name, "-", "_"))
	}
	return refuse("the option '%s' is not one the gate knows, so the value after its '=' may be npm's argument or the option's, and the command differs or is one the gate audits; to allow: pass the setting in the environment instead (npm_config_<name>=<value> npm …), or drop the option", shown)
}

// A variant is a name of the command line whose reading depends on the npm
// version: an option (o), a shorthand (s), or an abbreviation (a) that is an
// option's name to one version and an unknown name to another.
type variant struct {
	kind     byte
	name     string
	readings []string
}

// VariantCheck reads the vector under every combination of the readings of
// the version-dependent options it names (an older npm takes the next word of
// `--allow-git evil` as a package, a newer one as the option's value), and
// refuses when the readings differ and one of them is a gated command.
func (t *Table) VariantCheck(args []string) *Refusal {
	var present []variant
	seen := map[string]bool{}
	add := func(v variant) {
		key := string(v.kind) + ":" + v.name
		if !seen[key] {
			seen[key] = true
			present = append(present, v)
		}
	}
	for _, arg := range args {
		if IsTerminator(arg) {
			break
		}
		if !strings.HasPrefix(arg, "-") || len(arg) < 2 {
			continue
		}
		name, _, _ := strings.Cut(strings.TrimLeft(arg, "-"), "=")
		name = stripNo(name)
		if !nameChars(name, false) {
			continue
		}
		_, isOption := t.options[name]
		_, isShort := t.shorts[name]
		switch {
		case t.variantOptions[name] != nil:
			add(variant{'o', name, t.variantOptions[name]})
		case t.variantShorts[name] != nil:
			add(variant{'s', name, t.variantShorts[name]})
		case !isOption && !isShort:
			// Not an exact name: an abbreviation of a longer one in some
			// versions and not in others. It reads as unknown, or as any
			// option it begins.
			readings := map[string]bool{"@": true}
			versioned := false
			for _, k := range t.optionNames() {
				if !strings.HasPrefix(k, name) {
					continue
				}
				if vs := t.variantOptions[k]; vs != nil {
					versioned = true
					for _, r := range vs {
						readings[r] = true
					}
				} else {
					readings[t.options[k].reading()] = true
				}
			}
			if !versioned {
				continue
			}
			sorted := make([]string, 0, len(readings))
			for r := range readings {
				sorted = append(sorted, r)
			}
			sort.Strings(sorted)
			add(variant{'a', name, sorted})
		}
	}
	if len(present) == 0 {
		return nil
	}
	if len(present) > maxReadings {
		return refuse("the command names %d options that the npm versions the gate vouches for read differently (the first is '--%s'); too many to read every way; to allow: drop some of them or pass the settings in the environment (npm_config_<name>=<value>), then retry", len(present), present[0].name)
	}
	total := 1
	for _, v := range present {
		total *= len(v.readings)
	}
	reading := t.clone()
	gated, differ, first := false, false, ""
	for mask := 0; mask < total; mask++ {
		idx := mask
		for _, v := range present {
			r := v.readings[idx%len(v.readings)]
			idx /= len(v.readings)
			if v.kind == 's' {
				delete(reading.shorts, v.name)
				if r != "@" {
					reading.shorts[v.name] = strings.Fields(r)
				}
			} else {
				reading.options[v.name] = parseReading(r)
			}
		}
		p := reading.Parse(args, false)
		if word := p.CommandWord(); word != "" && SubcommandClass(word) != ClassNone {
			gated = true
		}
		words := p.Remain
		if SubcommandClass(p.CommandWord()) == ClassInit {
			words = words[:min(len(words), 2)]
		}
		sig := fmt.Sprintf("%q|%t|%d|%d|%d|%d", words, p.Global, len(p.Loose), len(p.Cluster), len(p.Negated), len(p.Unstable))
		if mask == 0 {
			first = sig
		} else if sig != first {
			differ = true
		}
	}
	if !gated || !differ {
		return nil
	}
	shown := ShowName("--" + present[0].name)
	if present[0].kind == 'a' {
		return refuse("'%s' is an abbreviation that the npm versions the gate vouches for read differently (it is an option's name to one and an unknown name, with the word after it a package, to another), so the gate cannot tell which packages npm would install; to allow: write the full option name npm defines with its value attached (--<name>=<value>), or drop it, then retry", shown)
	}
	return refuse("the option '%s' is read differently by the npm versions the gate vouches for (an older npm takes the word after it as a package, a newer one as its value), so the gate cannot tell which packages npm would install; to allow: write the value attached (%s=<value>), or drop the option or pass it in the environment (npm_config_<name>=<value> npm …), then retry", shown, shown)
}

// Hygiene refuses the arguments of a gated command that the gate's
// extractors and npm read differently: a line break (two arguments to an
// extractor, one to npm), a terminator before the command (npm reads every
// option after it as an argument), a lone dash (a stdin marker to an
// extractor, a package to npm), a package padded with white space (npm trims
// it), and the two option forms the gate cannot tell the meaning of. at is
// the 1-based position of the command word in args. After the terminator of
// npm exec and npm init only the first operand names a package: the rest are
// the child's own arguments.
func Hygiene(args []string, class Class, at int) *Refusal {
	lineBreak := refuse("an argument holds a line break, which the gate's extractors read as two arguments and npm as one; to allow: pass one package or value per argument, without line breaks, then retry")
	exec := class == ClassExec || class == ClassInit
	for _, arg := range args {
		if exec && arg == "--" {
			break
		}
		if strings.ContainsAny(arg, "\n\r") {
			return lineBreak
		}
	}
	for i := 0; i < at-1 && i < len(args); i++ {
		if args[i] == "--" {
			return refuse("the option terminator is written before the command, so npm reads the options after it as packages or arguments, which the gate does not read that way; to allow: write the command first and the terminator after it, then retry")
		}
	}
	r := Parse(args)
	for i := 1; i < len(r.Remain); i++ {
		if exec && i > 1 {
			break
		}
		arg := r.Remain[i]
		if strings.ContainsAny(arg, "\n\r") {
			return lineBreak
		}
		if arg == "-" {
			return refuse("a lone dash is an argument the gate's extractors skip as a stdin marker and npm fetches as a package; to allow: name the package, or drop the dash, then retry")
		}
		if padded(arg) {
			return refuse("a package argument is padded with white space, which npm trims and the gate does not, so the gate would audit another name than the one npm fetches; to allow: remove the white space from the argument, then retry")
		}
	}
	// --location=global, in any spelling: npm 8.1.0 parses it and does not act
	// on it, every later npm does, so the gate cannot tell whether the command
	// is global; -g is the one global form
	if r.LocationGlobal {
		return refuse("the location is set to global, which npm 8.1.0 parses and does not act on (its install reads only the global setting) and later versions do, so the gate cannot tell whether the command is global; to allow: use -g (or --global) for a global command, or drop the option, then retry")
	}
	if len(r.NegatedWord) > 0 {
		name := ShowName(r.NegatedWord[0])
		return refuse("'%s' negates an option that takes a value and is followed by a word, which npm gives to the option or leaves as an argument depending on the option's type and version, so the gate cannot tell whether the word is a package; to allow: write the word before the negated option (npm install <package> %s), so that nothing follows it, or give the plain option its value attached (--<name>=<value>), then retry", name, name)
	}
	return nil
}
