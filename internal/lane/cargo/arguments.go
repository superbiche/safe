package cargo

import (
	"regexp"
	"slices"
	"strings"
)

const manifestName = "Cargo.toml"

func words(list string) []string { return strings.Fields(list) }

// valueOptions are the options of cargo's commands that take the next word.
var valueOptions = words(`--config -Z -C --color --manifest-path -m --lockfile-path --target-dir --artifact-dir --message-format --profile --jobs -j --target
	--features -F --package -p --exclude --bin --example --test --bench --precise --rename --registry --path --git --branch --tag --rev --sync -s --base --root --index`)

// names are the full names of cargo's own short ones.
var names = map[string]string{"b": "build", "c": "check", "t": "test", "r": "run", "d": "doc", "rm": "remove"}

var (
	// builders compile the crates of Cargo.lock, or put them on this machine.
	builders = words("build check test run bench doc clippy fix rustc rustdoc fetch vendor package publish")
	// changers write Cargo.lock, and add and remove a Cargo.toml.
	changers = words("add remove update generate-lockfile")
	// builtin are cargo's own commands: an alias or a program of such a name
	// is never used.
	builtin = words(`add bench build check clean config doc fetch fix generate-lockfile git-checkout help info init install locate-project login
		logout metadata new owner package pkgid publish read-manifest remove report run rustc rustdoc search test tree uninstall update vendor
		verify-project version yank`)
	// readers are programs that extend cargo and compile no crate of the
	// project. A program of another name (nextest, miri, llvm-cov) may start a
	// build of its own, which no gate sees, so the project is judged before it.
	readers = words(`about audit binstall cache cyclonedx deny fmt install-update license machete outdated set-version sort sweep upgrade vet`)
	// commandName is what a report can name.
	commandName = regexp.MustCompile(`\A[A-Za-z0-9][A-Za-z0-9_-]{0,63}\z`)
)

// line is a cargo command as the lane reads it.
type line struct {
	// word is the command as written. verb is its full name, "" for one that is
	// not the lane's.
	word, verb string
	// external: a program that extends cargo, with options of its own.
	external bool
	// before are the words up to the command: a toolchain (+nightly) and
	// options of cargo itself. after are the ones that follow it.
	before, after []string
	dir           string
	manifest      string
	lockfile      string
	// shared are the options that also hold for a cargo that only resolves.
	shared                           []string
	locked, frozen, offline, noFetch bool
	dryRun                           bool
	path, git, registry              string
	precise                          string
	// named are the crates of the command.
	named []string
}

func readLine(args []string) line {
	l := line{}
	i := 0
	if len(args) > 0 && strings.HasPrefix(args[0], "+") {
		i = 1
	}
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		i = l.option(args, i)
	}
	if i >= len(args) {
		return l
	}
	l.before = args[:i]
	verb := args[i]
	l.word, l.after = verb, args[i+1:]
	if full := names[verb]; full != "" {
		verb = full
	}
	if !slices.Contains(slices.Concat(builtin, readers, builders), verb) {
		l.readExternal()
		return l
	}
	for j := 0; j < len(l.after); {
		word := l.after[j]
		if word == "--" {
			break
		}
		if strings.HasPrefix(word, "-") && word != "-" {
			j = l.option(l.after, j)
			continue
		}
		l.named = append(l.named, word)
		j++
	}
	if l.dryRun && slices.Contains(changers, verb) {
		l.noFetch = true
	}
	if verb == "install" && l.path != "" && l.git == "" && len(l.named) == 0 {
		// It compiles the package at a path, with the crates of its Cargo.lock.
		l.verb, l.manifest = verb, l.path+"/"+manifestName
	}
	if slices.Contains(builders, verb) || slices.Contains(changers, verb) {
		l.verb = verb
	}
	if l.noFetch {
		l.verb = ""
	}
	return l
}

// readExternal reads the few options that programs have in common with cargo.
// The rest are the program's own.
func (l *line) readExternal() {
	for j := 0; j < len(l.after) && l.after[j] != "--"; j++ {
		switch name, _, _ := strings.Cut(l.after[j], "="); name {
		case "--manifest-path", "--locked", "--frozen", "--offline", "--help", "-h", "--version", "-V":
			l.option(l.after, j)
		}
	}
	if !l.noFetch && commandName.MatchString(l.word) {
		l.verb, l.external = l.word, true
	}
}

// option reads the option at i and gives the place of the next word.
func (l *line) option(args []string, i int) int {
	name, value, attached := strings.Cut(args[i], "=")
	next := i + 1
	if len(name) > 2 && name[0] == '-' && name[1] != '-' && slices.Contains([]string{"-Z", "-C", "-F", "-j", "-p", "-m", "-s"}, name[:2]) {
		// "-Zscript" and "-j4".
		value, name, attached = args[i][2:], name[:2], true
	}
	if !attached && slices.Contains(valueOptions, name) && next < len(args) {
		value = args[next]
		next++
	}
	switch name {
	case "-C":
		l.dir = value
	case "--manifest-path", "-m":
		l.manifest = value
	case "--lockfile-path":
		l.lockfile = value
	case "--config", "-Z":
		l.shared = append(l.shared, name, value)
	case "--locked":
		l.locked = true
	case "--frozen":
		l.frozen = true
	case "--offline":
		l.offline = true
	case "--dry-run", "-n":
		l.dryRun = true
	case "--help", "-h", "--version", "-V", "--list":
		// It neither writes nor builds.
		l.noFetch = true
	case "--path":
		l.path = value
	case "--git":
		l.git = value
	case "--registry":
		l.registry = value
	case "--precise":
		l.precise = value
	case "--package", "-p":
		l.named = append(l.named, value)
	}
	return next
}

// changes reports whether the command is there to change Cargo.lock.
func (l line) changes() bool { return slices.Contains(changers, l.verb) }

// start are the words of the user's own command after the judgement: cargo may
// not change a Cargo.lock that was judged as it is.
func (l line) start() []string {
	if l.external {
		// Not every program knows --locked. The judged Cargo.lock is in place.
		return slices.Concat(l.before, []string{l.word}, l.after)
	}
	out := append(slices.Clone(l.before), l.verb)
	if !l.locked && !l.frozen {
		out = append(out, "--locked")
	}
	return append(out, l.after...)
}

// resolving are the words of a changing command for the copy of the project:
// the lane says itself which manifest it is about.
func (l line) resolving() (out []string) {
	for i := 0; i < len(l.after); {
		word := l.after[i]
		if word == "--" || !strings.HasPrefix(word, "-") {
			if word == "--" {
				return append(out, l.after[i:]...)
			}
			out = append(out, word)
			i++
			continue
		}
		next := (&line{}).option(l.after, i)
		name, _, _ := strings.Cut(word, "=")
		if name != "--manifest-path" && name != "-m" && name != "--config" && name != "-Z" && !strings.HasPrefix(word, "-Z") {
			out = append(out, l.after[i:next]...)
		}
		i = next
	}
	return out
}
