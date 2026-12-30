//go:build linux

package golang

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/releases"
)

func TestResolveGoLatest(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	old := now.Add(-10 * 24 * time.Hour).Format(time.RFC3339)
	young := now.Add(-6 * time.Hour).Format(time.RFC3339)
	eco, _ := projectlane.EcosystemOf(ecosystem)

	t.Run("at-latest fast path avoids listing when old enough", func(t *testing.T) {
		var listHits int
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/acme.test/old/@latest":
				w.Write([]byte(`{"Version":"v1.2.0","Time":"` + old + `"}`))
			case "/acme.test/old/@v/list":
				listHits++
				w.Write([]byte("v1.0.0\nv1.2.0\n"))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		reader := &releases.Reader{Client: srv.Client(), BaseFor: func(string) string { return srv.URL }, Registry: proxyRecords}
		latestCopy := *reader
		latestCopy.Registry = proxyLatest
		c := &command{env: goEnv{GOPROXY: "https://proxy.golang.org"}}
		r := &lane.Run{Policy: projectlane.ReleasePolicy{CooldownDays: 3}}

		modRoot, res, fail := c.resolveGoLatest(context.Background(), r, reader, &latestCopy, eco, now, map[string]string{}, "acme.test/old")
		if fail != "" || res.Missing != "" {
			t.Fatalf("unexpected failure=%q missing=%q", fail, res.Missing)
		}
		if modRoot != "acme.test/old" || res.Version != "v1.2.0" || res.Translated {
			t.Fatalf("got root=%q ver=%q translated=%v, want acme.test/old v1.2.0 false", modRoot, res.Version, res.Translated)
		}
		if listHits != 0 {
			t.Fatalf("expected 0 /@v/list hits on fast path, got %d", listHits)
		}
	})

	t.Run("at-latest young steps back via /@v/list and respects anchor ceiling", func(t *testing.T) {
		var infoHits []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/acme.test/mod/@latest":
				// v2.0.0 is retracted so /@latest points to v1.2.0 (which is young).
				w.Write([]byte(`{"Version":"v1.2.0","Time":"` + young + `"}`))
			case "/acme.test/mod/@v/list":
				w.Write([]byte("v1.0.0\nv1.1.0\nv1.2.0\nv2.0.0\n"))
			case "/acme.test/mod/@v/v1.1.0.info":
				infoHits = append(infoHits, "v1.1.0")
				w.Write([]byte(`{"Version":"v1.1.0","Time":"` + old + `"}`))
			case "/acme.test/mod/@v/v1.0.0.info":
				infoHits = append(infoHits, "v1.0.0")
				w.Write([]byte(`{"Version":"v1.0.0","Time":"` + old + `"}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		reader := &releases.Reader{Client: srv.Client(), BaseFor: func(string) string { return srv.URL }, Registry: proxyRecords}
		latestCopy := *reader
		latestCopy.Registry = proxyLatest
		c := &command{env: goEnv{GOPROXY: "https://proxy.golang.org"}}
		r := &lane.Run{Policy: projectlane.ReleasePolicy{CooldownDays: 3}}

		modRoot, res, fail := c.resolveGoLatest(context.Background(), r, reader, &latestCopy, eco, now, map[string]string{}, "acme.test/mod")
		if fail != "" || res.Missing != "" {
			t.Fatalf("unexpected failure=%q missing=%q", fail, res.Missing)
		}
		if modRoot != "acme.test/mod" || res.Version != "v1.1.0" || !res.Translated || res.TagVersion != "v1.2.0" {
			t.Fatalf("got root=%q ver=%q tag=%q translated=%v, want acme.test/mod v1.1.0 v1.2.0 true", modRoot, res.Version, res.TagVersion, res.Translated)
		}
		if len(infoHits) != 1 || infoHits[0] != "v1.1.0" {
			t.Fatalf("expected lazy .info lookup of only v1.1.0, got %v", infoHits)
		}
	})

	t.Run("subpackage walks up to module root when proxy lacks /@latest", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/acme.test/repo/@v/list":
				w.Write([]byte("v1.0.0\nv1.1.0\n"))
			case "/acme.test/repo/@v/v1.1.0.info":
				w.Write([]byte(`{"Version":"v1.1.0","Time":"` + young + `"}`))
			case "/acme.test/repo/@v/v1.0.0.info":
				w.Write([]byte(`{"Version":"v1.0.0","Time":"` + old + `"}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		reader := &releases.Reader{Client: srv.Client(), BaseFor: func(string) string { return srv.URL }, Registry: proxyRecords}
		latestCopy := *reader
		latestCopy.Registry = proxyLatest
		c := &command{env: goEnv{GOPROXY: "https://proxy.golang.org"}}
		r := &lane.Run{Policy: projectlane.ReleasePolicy{CooldownDays: 3}}

		modRoot, res, fail := c.resolveGoLatest(context.Background(), r, reader, &latestCopy, eco, now, map[string]string{}, "acme.test/repo/sub/pkg")
		if fail != "" || res.Missing != "" {
			t.Fatalf("unexpected failure=%q missing=%q", fail, res.Missing)
		}
		if modRoot != "acme.test/repo" || res.Version != "v1.0.0" || !res.Translated {
			t.Fatalf("got root=%q ver=%q translated=%v, want acme.test/repo v1.0.0 true", modRoot, res.Version, res.Translated)
		}
	})
}
