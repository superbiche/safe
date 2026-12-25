package dispatch

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/releasestate"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runconfig"
)

const usage = `safe: consolidated safe run, safe audit, and install wrapper tooling

USAGE
  safe run <args...>
  safe audit <args...>
  safe gate <tool> -- <args...>
  safe install [-g|--global] [--yes] <pkg> [...]
  safe install --manager npm|pnpm|yarn|bun|composer -g [--yes] [--trust-host] <pkg> [...]
  safe install --sandbox [--allow-scripts] <pkg> [...]
  safe vendor update --name NAME --path PATH --reason TEXT -- COMMAND...
  safe ref add <https url> --for PROJECT --why TEXT [--at BRANCH|TAG|COMMIT]
  safe release follow [--dry-run] [--checkout <dir>]
  safe setup [<machine> | --all | --machine <csv>]
  safe status
  safe doctor [--json]
  safe explain [--json]
  safe report-fp <spec> [--ecosystem <eco>] [--source <agent>] [--stdout]
  safe version
  safe help
`

// Help prints the commands.
func Help(h *host.Host, _ []string) int {
	fmt.Fprint(h.Stdout, usage)
	return 0
}

// Version prints the version of each program.
func Version(h *host.Host, _ []string) int {
	fmt.Fprintf(h.Stdout, "safe %s\n", h.Version)
	ctx, stop := host.Stoppable()
	defer stop()
	if code := show(ctx, h, "safe-run", "version"); code != 0 {
		return code
	}
	return show(ctx, h, "safe-audit", "--version")
}

// show runs a program of safe with this one's input and output.
func show(ctx context.Context, h *host.Host, name string, args ...string) int {
	cmd := h.Sibling(ctx, name, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = h.Stdin, h.Stdout, h.Stderr
	code := host.ExitCode(cmd.Run())
	if cmd.Process == nil {
		h.Errorf("safe: cannot start %s beside safe (%s): rerun install.sh", name, h.Dir)
	}
	return code
}

// Status prints what this installation is and what it gates.
func Status(h *host.Host, _ []string) int {
	fmt.Fprintf(h.Stdout, "safe %s\n\n=== roots ===\n", h.Version)
	printRoots(h, readRoots(h))
	ctx, stop := host.Stoppable()
	defer stop()
	for _, part := range [][2]string{{"run", "safe-run"}, {"audit", "safe-audit"}} {
		fmt.Fprintf(h.Stdout, "\n=== %s ===\n", part[0])
		if code := show(ctx, h, part[1], "status"); code != 0 {
			return code
		}
	}
	fmt.Fprintf(h.Stdout, "\n=== install ===\n")
	printGates(h)
	if tools, _, err := readTools(ctx, h); err == nil {
		tools.summary(h.Stdout)
	}
	line, _, _ := lastFollow(h, time.Now())
	fmt.Fprintln(h.Stdout, line)
	// Nobody waits for the scan of a project, so nobody sees one that fails.
	for _, kept := range projectlane.Scans(h.Roots.Data).Failed() {
		fmt.Fprintln(h.Stdout, kept.FailedLine())
	}
	return 0
}

// rootsReport is the roots of this installation as status and doctor show
// them.
type rootsReport struct {
	Source      string   `json:"source"`
	Record      string   `json:"record"`
	Home        string   `json:"home"`
	Config      string   `json:"config"`
	Data        string   `json:"data"`
	Bin         string   `json:"bin"`
	Completions string   `json:"completions"`
	Cache       string   `json:"cache"`
	Zshrc       string   `json:"zshrc"`
	Defaults    *bool    `json:"defaults_of_passwd_home"`
	Differing   []string `json:"differing"`
	PasswdHome  string   `json:"passwd_home"`
	SocketCache struct {
		Dir    string `json:"dir"`
		Origin string `json:"origin"`
	} `json:"socket_cache"`
}

func readRoots(h *host.Host) rootsReport {
	r := h.Roots
	report := rootsReport{
		Source: r.Source, Record: r.Record, Home: r.Home, Config: r.Config, Data: r.Data, Bin: r.Bin,
		Completions: r.Completions, Cache: r.Cache, Zshrc: r.Zshrc, Differing: []string{}, PasswdHome: host.PasswdHome(),
	}
	if report.PasswdHome != "" {
		report.Differing = r.Differing(report.PasswdHome)
		standard := len(report.Differing) == 0
		report.Defaults = &standard
	}
	report.SocketCache.Dir, report.SocketCache.Origin = socketCache(r, readConfig(h))
	return report
}

// readConfig is the run configuration, empty when it cannot be read: a report
// says what the programs do then, which is to use the defaults.
func readConfig(h *host.Host) runconfig.Config {
	cfg, err := runconfig.Read(h.Roots.Config + "/run/config.json")
	if err != nil {
		return runconfig.Config{}
	}
	return cfg
}

// socketCache is the directory of the Socket scores and why it is that one. A
// relative value would be the caller's current directory, where a file of a
// project would decide a verdict: it is refused.
func socketCache(r roots.Roots, cfg runconfig.Config) (dir, origin string) {
	dir, origin = r.Cache+"/socket", "the default, under the cache root"
	raw := installSetting(cfg, "socket", "cache_dir")
	if raw == "" {
		return dir, origin
	}
	if named, ok := directory(r, raw); ok {
		return named, "the configuration key install.socket.cache_dir"
	}
	shown := []rune(printable(raw))
	return dir, origin + ": the configuration key install.socket.cache_dir names a value that is not an absolute path (" +
		string(shown[:min(60, len(shown))]) + "), so it is refused"
}

// directory is a directory the operator names in a configuration: an absolute
// path, or one under their home.
func directory(r roots.Roots, value string) (dir string, ok bool) {
	if value == "~" {
		value = r.Home
	} else if rest, home := strings.CutPrefix(value, "~/"); home {
		value = r.Home + "/" + rest
	}
	return value, strings.HasPrefix(value, "/") && printable(value) == value
}

// installSetting reads a text value of a section of "install".
func installSetting(cfg runconfig.Config, name, key string) string {
	value, _ := section(section(cfg, "install"), name)[key].(string)
	return value
}

// section is an object of a configuration, empty when it is not there.
func section(object map[string]any, name string) map[string]any {
	inner, _ := object[name].(map[string]any)
	return inner
}

func (r rootsReport) origin() string {
	switch r.Source {
	case "record":
		return "the record " + r.Record
	case "dev-record":
		return "a development checkout, the record " + r.Record
	}
	return "a development checkout: no record, its own .safe-dev-roots (scanners and stores of the operator are never looked for here)"
}

func (r rootsReport) defaults() string {
	switch {
	case r.Defaults == nil:
		return "the passwd home could not be read, so nothing is said of the defaults"
	case *r.Defaults:
		return "these are the defaults of the passwd home"
	}
	return "NOT the defaults of the passwd home (" + strings.Join(r.Differing, ", ") + ")"
}

func printRoots(h *host.Host, r rootsReport) {
	fmt.Fprintf(h.Stdout, "roots:          %s\n", r.origin())
	for _, row := range [][2]string{
		{"home", r.Home}, {"config", r.Config}, {"data", r.Data}, {"bin", r.Bin}, {"completions", r.Completions}, {"cache", r.Cache}, {"zshrc", r.Zshrc},
		{"socket cache", r.SocketCache.Dir + " (" + r.SocketCache.Origin + ")"}, {"defaults", r.defaults()},
	} {
		fmt.Fprintf(h.Stdout, "  %-13s %s\n", row[0]+":", row[1])
	}
	if names := Ignored(h); len(names) > 0 {
		fmt.Fprintf(h.Stdout, "  ignored:      %s (set in the environment, not read: see the line printed at the start of the command)\n", strings.Join(names, ", "))
	}
}

// lastFollow is the last pass of the release follower: its line, the warning
// it deserves, and the document itself for doctor.
func lastFollow(h *host.Host, now time.Time) (line, warning string, document json.RawMessage) {
	raw, err := readOwn(h.Roots.Config + "/release-follow-status.json")
	if err == nil {
		if line, warning, err = releasestate.Report(string(raw), now.Unix()); err == nil {
			return line, warning, raw
		}
	}
	return "release follow: never run", "", nil
}

// Run hands the command to safe-run, which is a component an installation can
// be without.
func Run(h *host.Host, args []string) int {
	if !host.Executable(h.Dir + "/safe-run") {
		return h.Refuse(host.Policy, "safe: BLOCKED — safe-run is missing beside the dispatcher (%s): re-run install.sh (--run or --all) from a release checkout, at your terminal; details: safe explain", h.Dir)
	}
	return h.ExecSibling("safe-run", args...)
}

// ReleaseUsage answers a release command that does not exist.
func ReleaseUsage(h *host.Host, _ []string) int {
	return fail(h, "usage: safe release follow [--dry-run] [--checkout <dir>]")
}
