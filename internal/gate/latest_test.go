//go:build linux

package gate

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/roots"
)

func newMockRegistryServer(t *testing.T, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	now := time.Now().UTC()
	old := now.Add(-10 * 24 * time.Hour).Format(time.RFC3339)
	young := now.Add(-6 * time.Hour).Format(time.RFC3339)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits != nil {
			hits.Add(1)
		}
		switch r.URL.Path {
		case "/young":
			json.NewEncoder(w).Encode(map[string]any{
				"name":      "young",
				"dist-tags": map[string]string{"latest": "1.1.0"},
				"versions":  map[string]any{"1.0.0": map[string]any{}, "1.1.0": map[string]any{}},
				"time":      map[string]string{"1.0.0": old, "1.1.0": young},
			})
		case "/fresh":
			json.NewEncoder(w).Encode(map[string]any{
				"name":      "fresh",
				"dist-tags": map[string]string{"latest": "1.0.0"},
				"versions":  map[string]any{"1.0.0": map[string]any{}},
				"time":      map[string]string{"1.0.0": young},
			})
		case "/pypi/mytool/json":
			json.NewEncoder(w).Encode(map[string]any{
				"info": map[string]any{"name": "mytool", "version": "2.0.0"},
				"releases": map[string]any{
					"1.0.0": []map[string]any{{"upload_time_iso_8601": old, "yanked": false}},
					"2.0.0": []map[string]any{{"upload_time_iso_8601": young, "yanked": false}},
				},
			})
		case "/ac/me/acme-base":
			w.Write([]byte(`{"name":"acme-base","vers":"1.0.0","pubtime":"` + old + `","yanked":false}` + "\n" +
				`{"name":"acme-base","vers":"1.1.0","pubtime":"` + young + `","yanked":false}` + "\n"))
		case "/acme.test/base/@latest":
			w.Write([]byte(`{"Version":"v1.1.0","Time":"` + young + `"}`))
		case "/acme.test/base/@v/list":
			w.Write([]byte("v1.0.0\nv1.1.0\n"))
		case "/acme.test/base/@v/v1.0.0.info":
			w.Write([]byte(`{"Version":"v1.0.0","Time":"` + old + `"}`))
		case "/acme.test/base/@v/v1.1.0.info":
			w.Write([]byte(`{"Version":"v1.1.0","Time":"` + young + `"}`))
		case "/p2/acme/base.json":
			json.NewEncoder(w).Encode(map[string]any{
				"packages": map[string]any{
					"acme/base": []map[string]any{
						{"name": "acme/base", "version": "1.1.0", "published-time": young},
						{"name": "acme/base", "version": "1.0.0", "published-time": old},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestOrdinaryGatesTranslateLatestAndRewriteArgv(t *testing.T) {
	t.Parallel()
	srv := newMockRegistryServer(t, nil)
	defer srv.Close()

	cases := []struct {
		name         string
		tool         string
		args         []string
		wantAudit    string
		wantDelegate string
	}{
		{"pnpm global add", "pnpm", []string{"add", "-g", "young@latest"}, "young@1.0.0", "add -g young@1.0.0"},
		{"pnpm dlx", "pnpm", []string{"dlx", "young@latest", "--flag"}, "young@1.0.0", "dlx young@1.0.0 --flag"},
		{"yarn global add", "yarn", []string{"global", "add", "young@latest"}, "young@1.0.0", "global add young@1.0.0"},
		{"yarn classic add", "yarn", []string{"add", "young@latest"}, "young@1.0.0", "add young@1.0.0"},
		{"bun global add", "bun", []string{"add", "-g", "young@latest"}, "young@1.0.0", "add -g young@1.0.0"},
		{"bun x", "bun", []string{"x", "young@latest", "--help"}, "young@1.0.0", "x young@1.0.0 --help"},
		{"go install", "go", []string{"install", "acme.test/base@latest"}, "acme.test/base@v1.0.0", "install acme.test/base@v1.0.0"},
		{"go run keeps program args", "go", []string{"run", "acme.test/base@latest", "other@latest"}, "acme.test/base@v1.0.0", "run acme.test/base@v1.0.0 other@latest"},
		{"cargo install", "cargo", []string{"install", "acme-base@latest"}, "acme-base@1.0.0", "install acme-base@1.0.0"},
		{"uv tool install", "uv", []string{"tool", "install", "mytool@latest"}, "mytool@1.0.0", "tool install mytool==1.0.0"},
		{"uv tool run --from", "uv", []string{"tool", "run", "--from", "mytool@latest", "mytool"}, "mytool@1.0.0", "tool run --from mytool==1.0.0 mytool"},
		{"composer global require @latest", "composer", []string{"global", "require", "acme/base@latest"}, "acme/base@1.0.0", "global require acme/base:1.0.0"},
		{"composer global require :latest", "composer", []string{"global", "require", "acme/base:latest"}, "acme/base@1.0.0", "global require acme/base:1.0.0"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newMachine(t)
			m.file("status", "0\n")
			m.file("config/run/config.json", `{"install":{"cooldown_days":3}}`)
			m.program("tools/"+tc.tool, "#!/bin/sh\nprintf '%s' \"$*\" >"+m.root+"/delegated\n")
			stderr, _ := os.Create(filepath.Join(m.root, "stderr"))
			null, _ := os.Open(os.DevNull)
			defer stderr.Close()
			defer null.Close()
			g := New(&host.Host{
				Name:   "safe",
				Dir:    m.root + "/bin",
				Caller: callerenv.Capture([]string{"PATH=" + m.root + "/tools:/usr/bin:/bin", "HOME=" + m.root + "/home"}),
				Roots:  roots.Roots{Home: m.root, Config: m.root + "/config", Data: m.root + "/data", Bin: m.root + "/bin", Cache: m.root + "/cache", Source: "record"},
				Stdin:  null, Stdout: null, Stderr: stderr,
			})
			g.Wait = true
			g.latestBase = srv.URL

			code := g.Dispatch(tc.tool, tc.args)
			if code != 0 {
				t.Fatalf("code=%d want 0; stderr:\n%s", code, m.read("stderr"))
			}
			calls := m.read("calls")
			if !strings.Contains(calls, "package-audit "+tc.wantAudit+" ") {
				t.Fatalf("expected audit of %q, got calls:\n%s", tc.wantAudit, calls)
			}
			if strings.Contains(calls, "@latest") {
				t.Fatalf("audit unexpectedly saw @latest:\n%s", calls)
			}
			gotDel := m.read("delegated")
			if gotDel != tc.wantDelegate {
				t.Fatalf("delegated argv = %q, want %q", gotDel, tc.wantDelegate)
			}
			if !strings.Contains(m.read("stderr"), "safe: translated ") {
				t.Fatalf("expected translation notice on stderr, got:\n%s", m.read("stderr"))
			}
		})
	}
}

func TestOrdinaryGatesLatestNonePassAndPrivateSkip(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	srv := newMockRegistryServer(t, &hits)
	defer srv.Close()

	t.Run("all versions inside cooldown refuse 100 with exact handoff", func(t *testing.T) {
		m := newMachine(t)
		m.file("status", "0\n")
		m.file("config/run/config.json", `{"install":{"cooldown_days":3}}`)
		stderr, _ := os.Create(filepath.Join(m.root, "stderr"))
		null, _ := os.Open(os.DevNull)
		defer stderr.Close()
		defer null.Close()
		g := New(&host.Host{
			Name: "safe", Dir: m.root + "/bin",
			Caller: callerenv.Capture([]string{"HOME=" + m.root + "/home"}),
			Roots:  roots.Roots{Home: m.root, Config: m.root + "/config", Data: m.root + "/data", Bin: m.root + "/bin", Cache: m.root + "/cache", Source: "record"},
			Stdin:  null, Stdout: null, Stderr: stderr,
		})
		g.latestBase = srv.URL

		code := g.Dispatch("pnpm", []string{"add", "-g", "fresh@latest"})
		if code != host.Policy {
			t.Fatalf("code=%d want %d; stderr:\n%s", code, host.Policy, m.read("stderr"))
		}
		said := m.read("stderr")
		for _, want := range []string{"no version of fresh passes the 3-day cooldown", "fresh@1.0.0", "pnpm add -g fresh@1.0.0"} {
			if !strings.Contains(said, want) {
				t.Fatalf("missing %q in stderr:\n%s", want, said)
			}
		}
	})

	t.Run("registered private package never contacts public registry", func(t *testing.T) {
		hits.Store(0)
		m := newMachine(t)
		m.file("status", "0\n")
		m.file("config/run/config.json", `{"install":{"cooldown_days":3}}`)
		m.file("config/run/private-registries.json", `{"schema":"safe-private-registries/2","registries":{"acme":{"ecosystem":"npm","origin":"https://npm.acme.test","namespace":["@acme/*"]}}}`)
		stderr, _ := os.Create(filepath.Join(m.root, "stderr"))
		null, _ := os.Open(os.DevNull)
		defer stderr.Close()
		defer null.Close()
		g := New(&host.Host{
			Name: "safe", Dir: m.root + "/bin",
			Caller: callerenv.Capture([]string{"HOME=" + m.root + "/home"}),
			Roots:  roots.Roots{Home: m.root, Config: m.root + "/config", Data: m.root + "/data", Bin: m.root + "/bin", Cache: m.root + "/cache", Source: "record"},
			Stdin:  null, Stdout: null, Stderr: stderr,
		})
		g.AuditOnly = true
		g.latestBase = srv.URL

		code := g.Dispatch("pnpm", []string{"add", "-g", "@acme/ui@latest"})
		if code != 0 {
			t.Fatalf("code=%d want 0; stderr:\n%s", code, m.read("stderr"))
		}
		if hits.Load() != 0 {
			t.Fatalf("private @latest hit public registry %d times", hits.Load())
		}
	})

	t.Run("standalone skips when custom npm registry env is set", func(t *testing.T) {
		hits.Store(0)
		root := t.TempDir()
		var stderr bytes.Buffer
		out := TranslateLatestStandalone(
			roots.Roots{Config: root + "/config"},
			callerenv.Capture([]string{"npm_config_registry=https://mirror.example"}),
			&stderr,
			LatestRequest{Ecosystem: "npm", Name: "young", OrigSpec: "young@latest", Command: "npx", PinSep: "@"},
		)
		if out.Code != 0 || out.Translated {
			t.Fatalf("unexpected outcome %+v stderr=%q", out, stderr.String())
		}
		if hits.Load() != 0 {
			t.Fatalf("custom registry hit public registry %d times", hits.Load())
		}
	})
}
