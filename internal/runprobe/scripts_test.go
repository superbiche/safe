package runprobe

import (
	"os"
	"slices"
	"testing"

	"github.com/superbiche/safe/internal/runconfig"
)

func TestRegistryEnvironment(t *testing.T) {
	ca := t.TempDir() + "/bundle"
	if err := os.WriteFile(ca, nil, 0600); err != nil {
		t.Fatal(err)
	}
	net := map[string]any{"proxy": "https://proxy.invalid", "no_proxy": "local", "ca_file": ca}
	cfg := runconfig.Config{"install": map[string]any{"network": net}}
	if got := registryEnv(cfg); !slices.Equal(got, []string{"https_proxy=https://proxy.invalid", "http_proxy=https://proxy.invalid", "no_proxy=local", "CURL_CA_BUNDLE=" + ca, "SSL_CERT_FILE=" + ca}) {
		t.Fatal(got)
	}
	delete(net, "no_proxy")
	net["ca_file"] = "relative"
	for _, bad := range []string{"http://", "https://foo\nbar", "file:///tmp/x"} {
		net["proxy"] = bad
		if got := registryEnv(cfg); len(got) != 0 {
			t.Fatal(got)
		}
	}
}

func TestGrantWarnings(t *testing.T) {
	for data, want := range map[string]string{
		`{"verdict":"WARN","warn_causes":["socket_auth_failed","osv_unavailable"]}`: "infra",
		`{"verdict":"WARN","warn_causes":["socket_error","osv_affecting",null]}`:    "keep",
		`{"verdict":"WARN","warn_causes":[]}`:                                       "inconclusive",
		`{"verdict":"WARN","warn_causes":["socket_error"],"verdict":"GO"}`:          "inconclusive",
		"": "inconclusive",
	} {
		if got := grantStatus([]byte(data), 10); got != want {
			t.Fatal(data, got)
		}
	}
}
