package gate

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/host"
)

// The flags of the go command that take the next word, and those that do not.
var (
	goValueFlags = words(`-C -p -asmflags -buildmode -compiler -covermode -coverpkg -exec -gccgoflags -gcflags -installsuffix -ldflags -mod -modfile
		-overlay -pgo -pkgdir -reuse -tags -toolexec`)
	goSwitches = words(`-a -asan -buildvcs -cover -d -f -fix -i -insecure -json -linkshared -modcacherw -msan -n -race -t -tool -trimpath -u -v -work -x`)
)

var goProject = words("go.mod go.sum")

// goOperands splits the words after a go command. go stops reading flags at
// the first word that is none. unknown is a flag that could hold that word.
func goOperands(args []string) (flags, operands []string, unknown string) {
	for i := 0; i < len(args); i++ {
		word := args[i]
		if word == "--" {
			return args[:i], args[i+1:], unknown
		}
		if len(word) < 2 || word[0] != '-' {
			return args[:i], args[i:], unknown
		}
		// "--tags" is "-tags", and "=" attaches the value.
		name := "-" + strings.TrimLeft(word, "-")
		if strings.Contains(word, "=") || slices.Contains(goSwitches, name) {
			continue
		}
		if slices.Contains(goValueFlags, name) {
			i++
		} else {
			unknown = or(unknown, word)
		}
	}
	return args, nil, unknown
}

func goLocal(word string) bool { return strings.HasPrefix(word, ".") || strings.HasPrefix(word, "/") }

func golang(g *Gate, args []string) int {
	rewritten, code := g.goCheckRewrite(args)
	if code != 0 {
		return code
	}
	return g.Exec("go", rewritten...)
}

func (g *Gate) goCheck(args []string) int {
	_, code := g.goCheckRewrite(args)
	return code
}

func (g *Gate) translateGoLatest(named []string, cmdLabel string, firstOnly bool) int {
	limit := len(named)
	if firstOnly && limit > 1 {
		limit = 1
	}
	for i := 0; i < limit; i++ {
		word := named[i]
		if goLocal(word) || strings.HasPrefix(word, "-") || !strings.HasSuffix(word, "@latest") {
			continue
		}
		modPath := strings.TrimSuffix(word, "@latest")
		if modPath == "" || strings.HasSuffix(modPath, "/...") || slices.Contains(words("all std cmd tool work go toolchain"), modPath) {
			continue
		}
		first, _, _ := strings.Cut(modPath, "/")
		if !strings.Contains(first, ".") {
			continue
		}
		out := g.TranslateLatest(LatestRequest{
			Ecosystem: "go", Name: modPath, OrigSpec: word, Command: cmdLabel, PinSep: "@",
		})
		if out.Code != 0 {
			return out.Code
		}
		if out.Translated {
			named[i] = modPath + "@" + out.Version
		}
	}
	return 0
}

func (g *Gate) goCheckRewrite(args []string) ([]string, int) {
	args = slices.Clone(args)
	_, after, code := g.Route("go", args)
	if code != 0 {
		return nil, code
	}
	// Where the private modules of the project come from. The auditor follows
	// -C itself.
	private := func() int {
		return g.PrivateProject("go", "go", "go "+g.Subcommand, append([]string{"--project-dir", ".", "--"}, args...)...)
	}
	scan := func(there *Gate, resident bool) int {
		if code := private(); code != 0 || !there.Exists(goProject...) {
			return code
		}
		return there.scanProject(resident)
	}
	switch g.Subcommand {
	case "build", "test":
		there := g.goThere(after)
		return args, scan(there, there.Exists(goProject...) && there.goResident(after))
	case "vet", "list":
		// The scanner runs "go list" itself: a scan here would never end.
		return args, private()
	case "mod":
		if len(after) == 0 {
			return args, 0
		}
		switch after[0] {
		case "download":
			// "path@version" is downloaded whatever the project needs.
			_, named, _ := goOperands(after[1:])
			if code := g.translateGoLatest(named, "go mod download", false); code != 0 {
				return nil, code
			}
			chosen := slices.DeleteFunc(slices.Clone(named), func(word string) bool { return !strings.Contains(word, "@") })
			there := g.goThere(after[1:])
			if len(chosen) == 0 {
				return args, scan(there, false)
			}
			if code := private(); code != 0 {
				return nil, code
			}
			if len(chosen) < len(named) && there.Exists(goProject...) {
				if code := there.ScanProject(); code != 0 {
					return nil, code
				}
			}
			return args, g.CheckMany("go", goModules(chosen)...)
		case "tidy":
			return args, scan(g.goThere(after[1:]), false)
		case "vendor", "graph", "why", "verify":
			return args, private()
		}
	case "get":
		_, named, _ := goOperands(after)
		if code := g.translateGoLatest(named, "go get", false); code != 0 {
			return nil, code
		}
		return args, g.CheckMany("go", goModules(named)...)
	case "install":
		_, named, _ := goOperands(after)
		if code := g.translateGoLatest(named, "go install", false); code != 0 {
			return nil, code
		}
		// Without a version the project's go.mod decides.
		if len(named) == 0 || slices.ContainsFunc(named, func(word string) bool { return !strings.Contains(word, "@") }) {
			if code := private(); code != 0 {
				return nil, code
			}
		}
		return args, g.CheckMany("go", goModules(named)...)
	case "run":
		_, named, unknown := goOperands(after)
		if unknown != "" {
			return nil, g.refuse(host.Policy, "safe: BLOCKED go run — cannot identify the run target past unrecognized flag '%s'; to allow: rewrite it as '%s=<value>', then retry; details: safe explain", OptionName(unknown), OptionName(unknown))
		}
		// The words after the program are its own.
		if len(named) == 0 || goLocal(named[0]) || !strings.Contains(named[0], "@") {
			return args, private()
		}
		if code := g.translateGoLatest(named, "go run", true); code != 0 {
			return nil, code
		}
		return args, g.CheckMany("go", GoSpec(named[0]))
	}
	return args, 0
}

// goThere is the gate of the directory -C names, which go reads only as the
// first flag.
func (g *Gate) goThere(args []string) *Gate {
	if len(args) == 0 {
		return g
	}
	name, dir, attached := strings.Cut(args[0], "=")
	if !attached && len(args) > 1 {
		dir = args[1]
	}
	if name != "-C" && name != "--C" {
		return g
	}
	return g.at(dir)
}

// goModules are the packages to audit among the words of a command: neither a
// path of this machine, nor a set of packages the project already has, nor a
// removal, nor the version of Go itself.
func goModules(named []string) []string {
	var specs []string
	for _, word := range named {
		path, query, _ := strings.Cut(word, "@")
		if goLocal(word) || strings.HasPrefix(word, "-") || query == "none" || slices.Contains(words("all std cmd tool work go toolchain"), path) {
			continue
		}
		if query == "upgrade" {
			// The latest one, unless the project has a newer one already.
			query = ""
		}
		specs = append(specs, joinSpec(strings.TrimSuffix(path, "/..."), query))
	}
	return specs
}

var goDirective = regexp.MustCompile(`(?m)^go 1\.(\d+)`)

// goResident reports whether "go build" and "go test" have nothing to fetch:
// go may not change go.mod, and each module go.sum has code for is in the
// module cache, or vendor holds them. Whatever is not certain counts as an
// install.
func (g *Gate) goResident(args []string) bool {
	delegate, refusal := g.FindDelegate("go")
	if refusal != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd, finish := g.DelegateCommand(ctx, delegate, "env", "-json", "GOMOD", "GOMODCACHE", "GOWORK", "GOFLAGS")
	defer finish()
	// The question itself must not fetch another version of Go.
	cmd.Env = append(cmd.Env, "GOTOOLCHAIN=local")
	out, err := cmd.Output()
	var env struct{ GOMOD, GOMODCACHE, GOWORK, GOFLAGS string }
	if err != nil || json.Unmarshal(out, &env) != nil || !filepath.IsAbs(env.GOMOD) || env.GOMOD == os.DevNull || !filepath.IsAbs(env.GOMODCACHE) {
		return false
	}
	if env.GOWORK != "" && env.GOWORK != "off" {
		return false
	}
	flags, _, _ := goOperands(args)
	flags = append(strings.Fields(env.GOFLAGS), flags...)
	mode := ""
	for i, word := range flags {
		name, value, attached := strings.Cut("-"+strings.TrimLeft(word, "-"), "=")
		if !attached && i+1 < len(flags) {
			value = flags[i+1]
		}
		switch name {
		case "-mod":
			mode = value
		case "-modfile", "-overlay":
			return false
		}
	}
	root := filepath.Dir(env.GOMOD)
	if mode == "" || mode == "vendor" {
		_, err := os.Stat(root + "/vendor/modules.txt")
		if err == nil && mode == "" {
			// go 1.14 and later use vendor on their own.
			manifest, _ := os.ReadFile(env.GOMOD)
			minor := 0
			if found := goDirective.FindSubmatch(manifest); found != nil {
				minor, _ = strconv.Atoi(string(found[1]))
			}
			if minor >= 14 {
				return true
			}
		}
		if mode == "vendor" {
			return err == nil
		}
	}
	if mode != "" && mode != "readonly" {
		return false
	}
	sums, err := os.ReadFile(root + "/go.sum")
	if err != nil {
		return false
	}
	for line := range strings.Lines(string(sums)) {
		fields := strings.Fields(line)
		if len(fields) != 3 {
			return false
		}
		if strings.HasSuffix(fields[1], "/go.mod") {
			continue
		}
		module, version := goEscape(fields[0]), goEscape(fields[1])
		_, unpacked := os.Stat(env.GOMODCACHE + "/" + module + "@" + version)
		_, packed := os.Stat(env.GOMODCACHE + "/cache/download/" + module + "/@v/" + version + ".zip")
		if unpacked != nil && packed != nil {
			return false
		}
	}
	return true
}

// goEscape writes a module path as the cache does: "!a" for "A".
func goEscape(path string) string {
	var out strings.Builder
	for _, r := range path {
		if r >= 'A' && r <= 'Z' {
			out.WriteByte('!')
			r += 'a' - 'A'
		}
		out.WriteRune(r)
	}
	return out.String()
}
