package runprobe

import (
	"context"
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"time"

	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runconfig"
	"github.com/superbiche/safe/internal/strictjson"
)

// GrantAudit uses the same evidence as review. Exit 20 alone is sufficient
// to require deliberate confirmation even if the auditor lost its output.
func GrantAudit(r roots.Roots, spec string, timeout time.Duration) (string, int) {
	status, code, _ := HostAudit(r, spec, "npm", timeout)
	return status, code
}

func HostAudit(r roots.Roots, spec, ecosystem string, timeout time.Duration) (string, int, []byte) {
	auditor, err := Auditor()
	if err != nil || !executable(auditor) {
		return "missing", 127, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	raw, code := Audit(ctx, r, auditor, "--no-init", "package-audit", spec, "--ecosystem", ecosystem, "--json")
	return grantStatus(raw, code), code, raw
}

func grantStatus(raw []byte, code int) string {
	if code != 10 {
		status, _ := classify(raw, code)
		return status
	}
	// A damaged or contradictory WARN cannot establish an infrastructure-only
	// outage. In particular a null neighbor must not hide an adverse cause.
	doc, err := strictjson.ParseObject(raw)
	var verdict string
	var causes []string
	if err != nil || json.Unmarshal(doc["verdict"], &verdict) != nil || verdict != "WARN" || json.Unmarshal(doc["warn_causes"], &causes) != nil || len(causes) == 0 {
		return "inconclusive"
	}
	for _, cause := range causes {
		if !slices.Contains(infrastructure, cause) {
			return "keep"
		}
	}
	return "infra"
}

var proxyURL = regexp.MustCompile(`^https?://[^[:space:]\x00]+$`)

// Only settings from the recorded configuration can reach the registry
// client. Never inherit a caller's proxy, CA file or curl configuration.
func registryEnv(cfg runconfig.Config) []string {
	install, _ := cfg["install"].(map[string]any)
	net, _ := install["network"].(map[string]any)
	var env []string
	if proxy, _ := net["proxy"].(string); proxyURL.MatchString(proxy) {
		env = append(env, "https_proxy="+proxy, "http_proxy="+proxy)
	}
	if exclude, _ := net["no_proxy"].(string); exclude != "" {
		env = append(env, "no_proxy="+exclude)
	}
	if ca, _ := net["ca_file"].(string); len(ca) > 0 && ca[0] == '/' {
		if info, err := os.Stat(ca); err == nil && info.Mode().IsRegular() {
			env = append(env, "CURL_CA_BUNDLE="+ca, "SSL_CERT_FILE="+ca)
		}
	}
	return env
}

func ScriptDocument(r roots.Roots, name, version string) ([]byte, error) {
	return VersionDocument(r, "npm", name, version)
}

func VersionDocument(r roots.Roots, ecosystem, name, version string) ([]byte, error) {
	var url string
	switch ecosystem {
	case "npm":
		url = "https://registry.npmjs.org/" + name + "/" + version
	case "python":
		url = "https://pypi.org/pypi/" + name + "/" + version + "/json"
	default:
		return nil, os.ErrInvalid
	}
	cfg, err := runconfig.Read(r.Config + "/run/config.json")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := Command(ctx, r, "/usr/bin/curl", "-q", "-fsSL", "--proto", "=https", "--max-time", "10", url)
	cmd.Env = append(cmd.Env, registryEnv(cfg)...)
	return cmd.Output()
}
