package golang

import (
	"slices"
	"strconv"
	"strings"
)

func words(list string) []string { return strings.Fields(list) }

// The flags that take the next word: those of the commands the lane covers and
// those go test gives to the test program.
var valueFlags = words(`-C -p -asmflags -buildmode -compiler -covermode -coverpkg -exec -gccgoflags -gcflags -installsuffix -ldflags -mod -modfile
	-o -overlay -pgo -pkgdir -reuse -tags -toolexec -vettool -vet -go -compat
	-bench -benchtime -blockprofile -blockprofilerate -count -coverprofile -cpu -cpuprofile -fuzz -fuzzminimizetime -fuzztime -list -memprofile
	-memprofilerate -mutexprofile -mutexprofilefraction -outputdir -parallel -run -shuffle -skip -test.timeout -timeout -trace`)

// builtins are the programs "go tool" has of its own.
var builtins = words(`addr2line api asm buildid cgo compile covdata cover dist distpack doc fix link nm objdump pack pprof preprofile test2json trace vet`)

// line is a go command as the lane reads it.
type line struct {
	// verb is the command by its full name, "" for one that is not the lane's.
	verb string
	// dir is what -C names.
	dir string
	// after are the words after the command's name, without -C.
	after []string
	// The flags that say where go reads the modules from, the caller's GOFLAGS
	// included.
	mod, modfile, overlay string
	coverpkg              string
	// tags select the files of the project whose imports count.
	tags string
	// Boolean flags parsed as Go's flag package reads them.
	diff, help, modcacherw bool
	// named are the words that are no flag: packages, modules or a program with
	// its own words.
	named []string
}

// readLine reads the words after "go".
func readLine(args []string) line {
	l := line{}
	l.dir, args = chdir(args)
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return l
	}
	verb, rest := args[0], args[1:]
	if verb == "mod" {
		if len(rest) == 0 {
			return l
		}
		verb, rest = "mod "+rest[0], rest[1:]
	}
	if l.dir == "" {
		l.dir, rest = chdir(rest)
	}
	l.after = rest
	l.flags(rest, verb)
	if l.covers(verb) {
		l.verb = verb
	}
	return l
}

// chdir takes -C, which go accepts as the first flag only: before the command
// or right after it.
func chdir(args []string) (dir string, rest []string) {
	if len(args) == 0 {
		return "", args
	}
	name, value, attached := strings.Cut(args[0], "=")
	switch {
	case name != "-C" && name != "--C":
		return "", args
	case attached:
		return value, args[1:]
	case len(args) > 1:
		return args[1], args[2:]
	}
	return "", args
}

// flagParts splits a Go flag word into its single-dash name and any attached
// value. Go's flag package accepts one or two leading dashes only.
func flagParts(word string) (name, value string, attached, ok bool) {
	if len(word) < 2 || word[0] != '-' {
		return "", "", false, false
	}
	s := word[1:]
	if s[0] == '-' {
		s = s[1:]
	}
	if s == "" || s[0] == '-' || s[0] == '=' {
		return "", "", false, false
	}
	name, value, attached = strings.Cut(s, "=")
	return "-" + name, value, attached, true
}

// boolFlag reads a boolean flag as Go's flag package does.
func boolFlag(value string, attached bool) (bool, bool) {
	if !attached {
		return true, true
	}
	v, err := strconv.ParseBool(value)
	return v, err == nil
}

func (l *line) set(name, value string, attached bool) {
	switch name {
	case "-mod":
		l.mod = value
	case "-modfile":
		l.modfile = value
	case "-overlay":
		l.overlay = value
	case "-coverpkg":
		l.coverpkg = value
	case "-tags":
		l.tags = value
	case "-diff":
		v, ok := boolFlag(value, attached)
		l.diff = ok && v
	case "-modcacherw":
		if v, ok := boolFlag(value, attached); ok {
			l.modcacherw = v
		}
	case "-h", "-help":
		l.help = true
	}
}

func (l *line) flags(args []string, verb string) {
	l.named = nil
	for i := 0; i < len(args); i++ {
		word := args[i]
		if word == "--" {
			l.named = append(l.named, args[i+1:]...)
			return
		}
		if len(word) < 2 || word[0] != '-' {
			if verb == "run" || verb == "tool" {
				// What follows is the program's own.
				l.named = args[i:]
				return
			}
			l.named = append(l.named, word)
			if verb != "test" && verb != "vet" {
				// Only go test reads flags after a package.
				l.named = append(l.named, args[i+1:]...)
				return
			}
			continue
		}
		name, value, attached, ok := flagParts(word)
		if !ok {
			continue
		}
		if name == "-args" {
			return
		}
		if !attached && slices.Contains(valueFlags, name) && i+1 < len(args) {
			i++
			value = args[i]
		}
		l.set(name, value, attached)
	}
}

// settings adds the caller's GOFLAGS, under the flags of the command.
func (l *line) settings(goflags string) {
	l.mod, l.modfile, l.overlay, l.coverpkg, l.tags = "", "", "", "", ""
	l.diff, l.help, l.modcacherw = false, false, false
	for _, word := range splitQuoted(goflags) {
		name, value, attached, ok := flagParts(word)
		if !ok || name == "-diff" || name == "-h" || name == "-help" {
			continue
		}
		l.set(name, value, attached)
	}
	l.flags(l.after, l.verb)
}

// splitQuoted splits a GOFLAGS as go does: at spaces, with quotes around a
// whole element.
func splitQuoted(text string) (list []string) {
	for {
		text = strings.TrimLeft(text, " \t\r\n")
		if text == "" {
			return list
		}
		if quote := text[0]; quote == '"' || quote == '\'' {
			word, rest, _ := strings.Cut(text[1:], string(quote))
			list, text = append(list, word), rest
			continue
		}
		end := strings.IndexAny(text, " \t\r\n")
		if end < 0 {
			end = len(text)
		}
		list, text = append(list, text[:end]), text[end:]
	}
}

func isLocal(word string) bool {
	return word == "" || word[0] == '.' || word[0] == '/' || strings.HasSuffix(word, ".go")
}

// covers reports whether the lane judges the command. The ordinary gate keeps
// those that name a version of their own (go run pkg@v1, go install pkg@v1, go
// mod download mod@v1): they do not read the project. It keeps those too that
// neither change the project's modules nor compile them, such as go list.
func (l *line) covers(verb string) bool {
	versioned := func(named []string) bool {
		return slices.ContainsFunc(named, func(word string) bool { return strings.Contains(word, "@") })
	}
	switch verb {
	case "build", "test", "vet", "mod vendor":
		return true
	case "get":
		return !l.help
	case "mod tidy":
		// With -diff it writes nothing.
		return !l.diff
	case "install", "mod download":
		return !versioned(l.named)
	case "run":
		return len(l.named) > 0 && (isLocal(l.named[0]) || !strings.Contains(l.named[0], "@"))
	case "tool":
		return len(l.named) > 0 && !slices.Contains(builtins, l.named[0]) && !strings.Contains(l.named[0], "@")
	}
	return false
}

// changes reports whether the command may write go.mod and go.sum.
func (l *line) changes() bool {
	return l.verb == "get" || l.verb == "mod tidy" || l.mod == "mod" && l.verb != "mod download" && l.verb != "mod vendor"
}

// abroad reports whether the command names packages of other modules. go can
// then need a module that go.mod does not list, and go.sum has its hash.
func (l *line) abroad(modulePath string) bool {
	named := l.named
	switch l.verb {
	case "tool", "get", "mod tidy", "mod vendor":
		return false
	case "mod download":
		return len(named) > 0
	case "run":
		named = named[:1]
	}
	for _, word := range append(strings.Split(l.coverpkg, ","), named...) {
		first, _, _ := strings.Cut(word, "/")
		inside := word == modulePath || strings.HasPrefix(word, modulePath+"/") || strings.HasPrefix(word, modulePath+"...")
		if isLocal(word) || modulePath != "" && inside {
			continue
		}
		if word == "all" || strings.Contains(first, ".") {
			return true
		}
	}
	return false
}
