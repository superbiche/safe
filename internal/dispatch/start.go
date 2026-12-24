package dispatch

import (
	"context"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/seam"
	"github.com/superbiche/safe/share"
)

// The network settings that were taken from the environment once and are
// configuration now.
var networkNames = []string{
	"SSL_CERT_FILE", "SSL_CERT_DIR", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS",
	"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy",
}

const scannerName = "AUBE_SECURITY_SCANNER"

// What replaces an ignored variable, in the order it is said.
var replacements = []struct {
	text  string
	names []string
}{
	{"the roots are the record's (install.sh --config-dir/--data-dir/--bin-dir at your terminal changes them)", []string{
		"SAFE_BIN_DIR", "SAFE_CONFIG_DIR", "SAFE_DATA_DIR", "SAFE_RUN_CONFIG_DIR", "SAFE_RUN_DATA_DIR", "SAFE_AUDIT_CONFIG_DIR", "SAFE_AUDIT_DATA_DIR",
		"SAFE_AUDIT_BIN_DIR", "SAFE_ZSH_COMPLETION_DIR", "SAFE_ZSHRC", "SAFE_AUDIT_AUDIT_LOG", "SAFE_AUDIT_HOST_ALLOW_LOG"}},
	{"the Socket cache directory is the configuration key install.socket.cache_dir", []string{"SAFE_AUDIT_SOCKET_CACHE_DIR"}},
	{"there is one trust store, nothing to bless", []string{"SAFE_RUN_TRUST_OVERRIDE"}},
	{"a store is never seeded from a directory", []string{"SAFE_RUN_SEED_DIR"}},
	{"components are the ones beside safe", []string{
		"SAFE_AUDIT_BIN", "SAFE_AUDIT_PATH", "SAFE_GATE_AUDIT_BIN", "SAFE_GATE_LIB", "SAFE_CORE_BIN", "SAFE_RUN_PATH", "SAFE_AGENT_CONTRACT", "SAFE_AUDIT_SCANNER_DIR"}},
	{"a proxy and a certificate bundle are the configuration keys install.network.proxy, install.network.no_proxy and install.network.ca_file", networkNames},
	{"check the calling shell or launcher for an unnecessary SSL_CERT_FILE export", []string{"SSL_CERT_FILE"}},
	{"the Socket credential is the operator's, never the caller's: the vault mapping read by the credential helper, or socket login under the operator's home", []string{"SOCKET_"}},
	{"the scanner adapter beside safe is the delegate's scanner when it is installed", []string{scannerName}},
	{"the Socket consent is the argument --socket-consent, given by the gate after the operator's yes", []string{"SAFE_AUDIT_SOCKET_CONSENT"}},
	{"the gate hands its programs these as arguments, never as variables", []string{
		"SAFE_AUDIT_RESULT_OUT", "SAFE_AUDIT_ARTIFACT_LOCKFILE", "SAFE_AUDIT_NO_INIT", "SAFE_RUN_NO_INIT", "SAFE_RUN_RUNNER_ARGV0", "SAFE_GATE_TTY_MIRROR"}},
	{"the scan mode, its cache and the advisory sources are flags and constants, never variables", []string{
		"SAFE_AUDIT_SCAN_MODE", "SAFE_AUDIT_ALLOW_MISSING_TOOLS", "SAFE_AUDIT_SCAN_NO_CACHE", "SAFE_AUDIT_SCAN_CACHE_TTL_SECONDS",
		"SAFE_AUDIT_GRYPE_DB_MAX_AGE_DAYS", "SAFE_AUDIT_CISA_KEV_URL"}},
}

// Ignored lists, sorted, the variables the caller set that name something of
// safe's and change nothing.
func Ignored(h *host.Host) []string {
	listed := listedNames()
	passed, _ := seam.Value("env_passthrough")
	var names []string
	for _, name := range h.Caller.Names() {
		value := h.Caller.Get(name)
		if value == "" {
			continue
		}
		switch {
		case strings.HasPrefix(name, "SAFE_TEST_"):
		case strings.HasPrefix(name, "SAFE_"):
			if passed != "all" && !slices.Contains(listed, name) {
				names = append(names, name)
			}
		case name == scannerName:
			// The gate sets the adapter beside safe for every delegate, and a
			// gate started below that delegate inherits it.
			adapter := h.Dir + "/safe-scanner.mjs"
			if info, err := os.Stat(adapter); value != adapter || err != nil || !info.Mode().IsRegular() {
				names = append(names, name)
			}
		case strings.HasPrefix(name, "SOCKET_") || slices.Contains(networkNames, name):
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// listedNames is what safe takes from its caller (share/env.list).
func listedNames() []string {
	var names []string
	for line := range strings.Lines(share.Env()) {
		if name, _, ok := strings.Cut(line, "\t"); ok && !strings.HasPrefix(name, "#") {
			names = append(names, name)
		}
	}
	return names
}

// SayIgnored prints one line about them, before the command says anything, so
// that the last line of a refusal stays the refusal.
func SayIgnored(h *host.Host) {
	names := Ignored(h)
	if len(names) == 0 {
		return
	}
	line := "safe: ignoring " + strings.Join(names, ", ") + " from the environment (not read any more)"
	for _, r := range replacements {
		if slices.ContainsFunc(names, func(name string) bool {
			return slices.Contains(r.names, name) || r.names[0] == "SOCKET_" && strings.HasPrefix(name, "SOCKET_")
		}) {
			line += "; " + r.text
		}
	}
	h.Errorf("%s; safe takes from the environment only the names safe doctor lists", line)
}

// SayMissingTools names the plain tools this machine lacks, for the commands
// that report on it. A command that needs one refuses when it needs it.
func SayMissingTools(h *host.Host) {
	var missing []string
	for line := range strings.Lines(share.Tools()) {
		field := strings.Split(line, "\t")
		if len(field) < 7 || strings.HasPrefix(field[0], "#") || field[1] != "plain" {
			continue
		}
		if _, err := host.Tool(field[0]); err != nil {
			missing = append(missing, field[0]+" ("+host.Package(field[0])+")")
		}
	}
	if len(missing) > 0 {
		h.Errorf("safe: note — %d plain tool(s) missing from %s: %s; install them; details: safe doctor",
			len(missing), strings.ReplaceAll(host.SystemPath(), ":", " and "), strings.Join(missing, ", "))
	}
}

// interruptible ends the processes a command started when it is asked to stop.
func interruptible() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGHUP, syscall.SIGTERM)
}

// fail prints one line and returns the status of a usage or a working error,
// which is not a refusal.
func fail(h *host.Host, format string, args ...any) int {
	h.Errorf("safe: "+format, args...)
	return 1
}

// printable replaces what would act on a terminal.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r >= 0x7f && r < 0xa0 {
			return '?'
		}
		return r
	}, s)
}

// readOwn reads a record safe wrote itself. A link in its place is not one.
func readOwn(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	return jsonfile.ReadRegular(path)
}
