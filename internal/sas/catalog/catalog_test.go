package catalog

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// fixture answers requests from a fixed table and fails the test on any other URL.
type fixture struct {
	t      *testing.T
	mu     sync.Mutex
	routes map[string]func(*http.Request) *http.Response
	asked  []string
}

func newFixture(t *testing.T) *fixture {
	return &fixture{t: t, routes: map[string]func(*http.Request) *http.Response{}}
}

func (f *fixture) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.asked = append(f.asked, req.URL.String())
	route, ok := f.routes[req.URL.String()]
	f.mu.Unlock()
	if req.Header.Get("Authorization") != "" || req.Header.Get("Cookie") != "" {
		f.t.Errorf("credentials sent to %s", req.URL)
	}
	if !ok {
		f.t.Errorf("unexpected request to %s", req.URL)
		return nil, errors.New("no route")
	}
	return route(req), nil
}

func (f *fixture) body(url string, status int, body []byte) {
	f.routes[url] = func(*http.Request) *http.Response { return answer(status, body, nil) }
}

func (f *fixture) json(url string, doc any) {
	raw, err := json.Marshal(doc)
	if err != nil {
		f.t.Fatal(err)
	}
	f.body(url, http.StatusOK, raw)
}

func (f *fixture) redirect(from, to string) {
	f.routes[from] = func(*http.Request) *http.Response {
		return answer(http.StatusFound, nil, http.Header{"Location": {to}})
	}
}

func answer(status int, body []byte, header http.Header) *http.Response {
	if header == nil {
		header = http.Header{}
	}
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body))}
}

var now = time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)

const (
	codexPackument = "https://registry.npmjs.org/@openai%2Fcodex"
	codexTarball   = "https://registry.npmjs.org/@openai/codex/-/codex-0.9.0.tgz"
)

var tarballBytes = []byte("synthetic npm tarball bytes, never extracted")

func sri(b []byte) string {
	sum := sha512.Sum512(b)
	return "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
}

func sha1hex(b []byte) string   { s := sha1.Sum(b); return hex.EncodeToString(s[:]) }
func sha256hex(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// npmFixture serves @openai/codex: 0.9.0 stable, 0.10.0 deprecated latest,
// 0.11.0-alpha.1 prerelease.
func npmFixture(t *testing.T) *fixture {
	f := newFixture(t)
	f.json(codexPackument, map[string]any{
		"name":      "@openai/codex",
		"dist-tags": map[string]string{"latest": "0.10.0", "next": "0.11.0-alpha.1"},
		"versions": map[string]any{
			"0.9.0":          map[string]any{"name": "@openai/codex", "version": "0.9.0"},
			"0.10.0":         map[string]any{"name": "@openai/codex", "version": "0.10.0", "deprecated": "broken"},
			"0.11.0-alpha.1": map[string]any{"name": "@openai/codex", "version": "0.11.0-alpha.1"},
		},
		"time": map[string]string{
			"modified":       "2026-12-20T00:00:00.000Z",
			"0.9.0":          "2026-12-01T10:00:00.123Z",
			"0.10.0":         "2026-12-10T10:00:00.000Z",
			"0.11.0-alpha.1": "2026-12-20T00:00:00.000Z",
		},
	})
	f.json(codexPackument+"/0.9.0", manifestDoc("@openai/codex", "0.9.0", codexTarball, sri(tarballBytes), sha1hex(tarballBytes)))
	f.body(codexTarball, http.StatusOK, tarballBytes)
	return f
}

func manifestDoc(name, version, tarball, integrity, shasum string) map[string]any {
	return map[string]any{"name": name, "version": version,
		"dist": map[string]any{"tarball": tarball, "integrity": integrity, "shasum": shasum}}
}

func lookupWith(f *fixture, req Request) (Release, error) {
	return newCollector(f).lookup(context.Background(), req, now)
}

func TestNPMScopedExact(t *testing.T) {
	f := npmFixture(t)
	got, err := lookupWith(f, Request{Ecosystem: "npm", Name: "@openai/codex", Version: "0.9.0"})
	if err != nil {
		t.Fatal(err)
	}
	want := Release{Ecosystem: "npm", Name: "@openai/codex", Version: "0.9.0", Source: codexTarball,
		Integrity: sri(tarballBytes), SHA256: sha256hex(tarballBytes), PublishedAt: "2026-12-01T10:00:00Z"}
	if got != want {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	raw, _ := json.Marshal(got)
	for _, key := range []string{`"ecosystem"`, `"name"`, `"version"`, `"source"`, `"integrity"`, `"sha256"`, `"published_at"`} {
		if !bytes.Contains(raw, []byte(key)) {
			t.Errorf("json lacks %s: %s", key, raw)
		}
	}
}

func TestNPMNewestSkipsDeprecatedAndPrerelease(t *testing.T) {
	got, err := lookupWith(npmFixture(t), Request{Ecosystem: "npm", Name: "@openai/codex"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != "0.9.0" {
		t.Fatalf("newest eligible stable = %q, want 0.9.0", got.Version)
	}
}

func TestNPMExactDeprecatedRefused(t *testing.T) {
	_, err := lookupWith(npmFixture(t), Request{Ecosystem: "npm", Name: "@openai/codex", Version: "0.10.0"})
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("err = %v, want ErrUnsupported", err)
	}
}

func TestNPMRefusals(t *testing.T) {
	cases := []struct {
		name  string
		setup func(f *fixture)
		want  error
	}{
		{"integrity mismatch", func(f *fixture) { f.body(codexTarball, http.StatusOK, []byte("other bytes")) }, ErrIntegrity},
		{"shasum mismatch", func(f *fixture) {
			f.json(codexPackument+"/0.9.0", manifestDoc("@openai/codex", "0.9.0", codexTarball, sri(tarballBytes), strings.Repeat("0", 40)))
		}, ErrIntegrity},
		{"non canonical tarball", func(f *fixture) {
			f.json(codexPackument+"/0.9.0", manifestDoc("@openai/codex", "0.9.0", "https://evil.example/codex-0.9.0.tgz", sri(tarballBytes), ""))
		}, ErrUnsupported},
		{"sha1 only integrity", func(f *fixture) {
			f.json(codexPackument+"/0.9.0", manifestDoc("@openai/codex", "0.9.0", codexTarball, "sha1-"+base64.StdEncoding.EncodeToString(make([]byte, 20)), ""))
		}, ErrUnsupported},
		{"two integrity tokens", func(f *fixture) {
			f.json(codexPackument+"/0.9.0", manifestDoc("@openai/codex", "0.9.0", codexTarball, sri(tarballBytes)+" "+sri(tarballBytes), ""))
		}, ErrMetadata},
		{"short sha512", func(f *fixture) {
			f.json(codexPackument+"/0.9.0", manifestDoc("@openai/codex", "0.9.0", codexTarball, "sha512-AAAA", ""))
		}, ErrMetadata},
		{"malformed shasum", func(f *fixture) {
			f.json(codexPackument+"/0.9.0", manifestDoc("@openai/codex", "0.9.0", codexTarball, sri(tarballBytes), "XYZ"))
		}, ErrMetadata},
		{"manifest of another version", func(f *fixture) {
			f.json(codexPackument+"/0.9.0", manifestDoc("@openai/codex", "0.9.1", codexTarball, sri(tarballBytes), ""))
		}, ErrMetadata},
		{"manifest repeats a member", func(f *fixture) {
			f.body(codexPackument+"/0.9.0", http.StatusOK, []byte(`{"name":"@openai/codex","name":"@openai/codex","version":"0.9.0","dist":{}}`))
		}, ErrMetadata},
		{"manifest respells a member", func(f *fixture) {
			m := manifestDoc("@openai/codex", "0.9.0", codexTarball, sri(tarballBytes), "")
			m["Dist"] = m["dist"]
			f.json(codexPackument+"/0.9.0", m)
		}, ErrMetadata},
		{"encoded tarball", func(f *fixture) {
			f.routes[codexTarball] = func(*http.Request) *http.Response {
				return answer(http.StatusOK, tarballBytes, http.Header{"Content-Encoding": {"gzip"}})
			}
		}, ErrUnsupported},
		{"duplicate encoding", func(f *fixture) {
			f.routes[codexTarball] = func(*http.Request) *http.Response {
				return answer(http.StatusOK, tarballBytes, http.Header{"Content-Encoding": {"", "gzip"}})
			}
		}, ErrUnsupported},
		{"unsolicited range on tarball", func(f *fixture) {
			f.routes[codexTarball] = func(*http.Request) *http.Response {
				return answer(http.StatusOK, tarballBytes, http.Header{"Content-Range": {"bytes 0-35/100"}})
			}
		}, ErrUnavailable},
		{"unsolicited range on manifest", func(f *fixture) {
			path := codexPackument + "/0.9.0"
			serve := f.routes[path]
			f.routes[path] = func(r *http.Request) *http.Response {
				resp := serve(r)
				resp.Header.Set("Content-Range", "bytes 0-345/1000")
				return resp
			}
		}, ErrUnavailable},
		{"duplicate encoding on manifest", func(f *fixture) {
			path := codexPackument + "/0.9.0"
			serve := f.routes[path]
			f.routes[path] = func(r *http.Request) *http.Response {
				resp := serve(r)
				resp.Header.Add("Content-Encoding", "identity")
				resp.Header.Add("Content-Encoding", "gzip")
				return resp
			}
		}, ErrUnavailable},
		{"packument repeats a hostile key", func(f *fixture) {
			f.body(codexPackument, http.StatusOK, []byte(`{"name":"@openai/codex","time":{"SECRET":"a","SECRET":"b"}}`))
		}, ErrUnavailable},
		{"tarball redirect", func(f *fixture) { f.redirect(codexTarball, "https://evil.example/x.tgz") }, ErrUnsupported},
		{"tarball error status", func(f *fixture) { f.body(codexTarball, http.StatusInternalServerError, []byte("SECRET-BODY")) }, ErrUnavailable},
		{"packument for another package", func(f *fixture) {
			f.json(codexPackument, map[string]any{"name": "codex", "versions": map[string]any{}})
		}, ErrUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := npmFixture(t)
			tc.setup(f)
			_, err := lookupWith(f, Request{Ecosystem: "npm", Name: "@openai/codex", Version: "0.9.0"})
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "evil.example") {
				t.Fatalf("error carries answer content: %v", err)
			}
		})
	}
}

func TestNewestErrorDoesNotQuoteTheRegistry(t *testing.T) {
	f := newFixture(t)
	f.json("https://registry.npmjs.org/left-pad", map[string]any{
		"name": "left-pad", "dist-tags": map[string]string{"latest": "SECRET\x1b[31m"}, "versions": map[string]any{},
	})
	_, err := lookupWith(f, Request{Ecosystem: "npm", Name: "left-pad"})
	if !errors.Is(err, ErrMetadata) || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("err = %v, want ErrMetadata without the registry's text", err)
	}
}

func TestNPMFuturePublishTime(t *testing.T) {
	f := npmFixture(t)
	_, err := newCollector(f).lookup(context.Background(), Request{Ecosystem: "npm", Name: "@openai/codex", Version: "0.9.0"},
		time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC))
	if !errors.Is(err, ErrMetadata) || !strings.Contains(err.Error(), "future") {
		t.Fatalf("err = %v, want a future-date refusal", err)
	}
}

func TestNPMNoOwnTime(t *testing.T) {
	f := newFixture(t)
	f.json("https://registry.npmjs.org/left-pad", map[string]any{
		"name": "left-pad", "dist-tags": map[string]string{"latest": "1.0.0"},
		"versions": map[string]any{"1.0.0": map[string]any{}},
		"time":     map[string]string{"modified": "2026-01-01T00:00:00Z"},
	})
	_, err := lookupWith(f, Request{Ecosystem: "npm", Name: "left-pad", Version: "1.0.0"})
	if !errors.Is(err, ErrMetadata) {
		t.Fatalf("err = %v, want ErrMetadata (a bound is not a publish time)", err)
	}
}

func TestArchiveSizeLimit(t *testing.T) {
	saved := maxArchive
	maxArchive = 8
	defer func() { maxArchive = saved }()
	f := npmFixture(t)
	// a body longer than the limit with no announced length
	f.routes[codexTarball] = func(*http.Request) *http.Response {
		r := answer(http.StatusOK, tarballBytes, nil)
		r.ContentLength = -1
		return r
	}
	_, err := lookupWith(f, Request{Ecosystem: "npm", Name: "@openai/codex", Version: "0.9.0"})
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("err = %v, want a size-limit refusal", err)
	}
}

func TestMetadataSizeLimit(t *testing.T) {
	saved := maxManifest
	maxManifest = 8
	defer func() { maxManifest = saved }()
	_, err := lookupWith(composerFixture(t, nil), Request{Ecosystem: "composer", Name: "monolog/monolog"})
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("err = %v, want a size-limit refusal", err)
	}
}

// endless is an archive body that never ends; it cancels the lookup once read.
type endless struct {
	ctx    context.Context
	cancel context.CancelFunc
}

func (e endless) Read(p []byte) (int, error) {
	e.cancel()
	return 0, e.ctx.Err()
}
func (endless) Close() error { return nil }

func TestCancelledDuringArchive(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := npmFixture(t)
	f.routes[codexTarball] = func(req *http.Request) *http.Response {
		r := answer(http.StatusOK, nil, nil)
		r.Body, r.ContentLength = endless{req.Context(), cancel}, -1
		return r
	}
	_, err := newCollector(f).lookup(ctx, Request{Ecosystem: "npm", Name: "@openai/codex", Version: "0.9.0"}, now)
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "cancelled") {
		t.Fatalf("err = %v, want a cancellation", err)
	}
}

func TestCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := newCollector(npmFixture(t)).lookup(ctx, Request{Ecosystem: "npm", Name: "@openai/codex", Version: "0.9.0"}, now)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}
}

func TestInvalidRequests(t *testing.T) {
	cases := []Request{
		{Ecosystem: "pypi", Name: "requests", Version: "1.0.0"},
		{Ecosystem: "", Name: "left-pad", Version: "1.0.0"},
		{Ecosystem: "npm", Name: "../etc/passwd"},
		{Ecosystem: "npm", Name: "left-pad", Version: "^1.0.0"},
		{Ecosystem: "npm", Name: "left-pad", Version: "latest"},
		{Ecosystem: "npm", Name: "https://evil.example/x.tgz"},
		{Ecosystem: "composer", Name: "monolog", Version: "1.0.0"},
		{Ecosystem: "composer", Name: "monolog/monolog", Version: "dev-main"},
		{Ecosystem: "composer", Name: "monolog/monolog", Version: "^3.0"},
		{Ecosystem: "composer", Name: "Monolog/Monolog"},
	}
	for _, req := range cases {
		f := newFixture(t)
		if _, err := lookupWith(f, req); !errors.Is(err, ErrRequest) {
			t.Errorf("%+v: err = %v, want ErrRequest", req, err)
		}
		if len(f.asked) != 0 {
			t.Errorf("%+v: asked %v before validating", req, f.asked)
		}
	}
	if _, err := newCollector(newFixture(t)).lookup(context.Background(), Request{Ecosystem: "npm", Name: "left-pad"}, time.Time{}); !errors.Is(err, ErrRequest) {
		t.Errorf("zero now: err = %v, want ErrRequest", err)
	}
}

func TestDefaultTransportIgnoresProxy(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
	c := newCollector(nil)
	for _, client := range []*http.Client{c.meta, c.archive} {
		tr, ok := client.Transport.(*http.Transport)
		if !ok || tr.Proxy != nil {
			t.Fatalf("transport %T reads a proxy", client.Transport)
		}
	}
	if !c.archive.Transport.(*http.Transport).DisableCompression {
		t.Fatal("archive transport negotiates compression")
	}
}

// --- Composer ---

const (
	commit         = "0123456789abcdef0123456789abcdef01234567"
	monologP2      = "https://repo.packagist.org/p2/monolog/monolog.json"
	monologZipball = "https://api.github.com/repos/Seldaek/monolog/zipball/" + commit
	monologLegacy  = "https://codeload.github.com/Seldaek/monolog/legacy.zip/" + commit
)

var zipBytes = []byte("synthetic zip archive bytes, never extracted")

func composerDist(url, reference string, shasum any) map[string]any {
	return map[string]any{"type": "zip", "url": url, "reference": reference, "shasum": shasum}
}

// composerFixture serves monolog/monolog minified: v3.1.0-RC1 (newest, a
// prerelease), v3.0.0 (stable, GitHub zipball) and v2.9.0.
func composerFixture(t *testing.T, mutate func(stable map[string]any)) *fixture {
	stable := map[string]any{"version": "v3.0.0", "version_normalized": "3.0.0.0",
		"time": "2026-12-02T08:30:00+00:00", "dist": composerDist(monologZipball, commit, "")}
	if mutate != nil {
		mutate(stable)
	}
	f := newFixture(t)
	f.json(monologP2, map[string]any{
		"minified": "composer/2.0",
		"packages": map[string]any{"monolog/monolog": []any{
			map[string]any{"name": "monolog/monolog", "version": "v3.1.0-RC1", "version_normalized": "3.1.0.0-RC1",
				"time": "2026-12-20T00:00:00+00:00", "dist": composerDist(monologZipball, commit, "")},
			stable,
			map[string]any{"version": "v2.9.0", "version_normalized": "2.9.0.0", "time": "2026-01-02T00:00:00+00:00",
				"dist": composerDist("https://api.github.com/repos/Seldaek/monolog/zipball/"+strings.Repeat("a", 40), strings.Repeat("a", 40), "")},
		}},
	})
	f.redirect(monologZipball, monologLegacy)
	f.body(monologLegacy, http.StatusOK, zipBytes)
	return f
}

func TestComposerNewestStableThroughGitHubRedirect(t *testing.T) {
	got, err := lookupWith(composerFixture(t, nil), Request{Ecosystem: "composer", Name: "monolog/monolog"})
	if err != nil {
		t.Fatal(err)
	}
	want := Release{Ecosystem: "composer", Name: "monolog/monolog", Version: "v3.0.0", Source: monologZipball,
		Integrity: "shasum:" + sha1hex(zipBytes), SHA256: sha256hex(zipBytes), PublishedAt: "2026-12-02T08:30:00Z"}
	if got != want {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
}

func TestComposerDeclaredShasum(t *testing.T) {
	f := composerFixture(t, func(s map[string]any) { s["dist"] = composerDist(monologZipball, commit, sha1hex(zipBytes)) })
	if _, err := lookupWith(f, Request{Ecosystem: "composer", Name: "monolog/monolog", Version: "v3.0.0"}); err != nil {
		t.Fatalf("matching shasum: %v", err)
	}
}

func TestComposerRefusals(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(map[string]any)
		setup  func(*fixture)
		want   error
	}{
		{"shasum mismatch", func(s map[string]any) { s["dist"] = composerDist(monologZipball, commit, strings.Repeat("b", 40)) }, nil, ErrIntegrity},
		{"malformed shasum", func(s map[string]any) { s["dist"] = composerDist(monologZipball, commit, "nothex") }, nil, ErrMetadata},
		{"reference differs", func(s map[string]any) { s["dist"] = composerDist(monologZipball, strings.Repeat("c", 40), "") }, nil, ErrMetadata},
		{"branch archive", func(s map[string]any) {
			s["dist"] = composerDist("https://api.github.com/repos/Seldaek/monolog/zipball/main", commit, "")
		}, nil, ErrUnsupported},
		{"other host", func(s map[string]any) {
			s["dist"] = composerDist("https://evil.example/monolog.zip", commit, "")
		}, nil, ErrUnsupported},
		{"plain http", func(s map[string]any) {
			s["dist"] = composerDist("http://api.github.com/repos/Seldaek/monolog/zipball/"+commit, commit, "")
		}, nil, ErrUnsupported},
		{"tar dist", func(s map[string]any) { s["dist"].(map[string]any)["type"] = "tar" }, nil, ErrUnsupported},
		{"no dist", func(s map[string]any) { s["dist"] = "__unset" }, nil, ErrUnsupported},
		{"future time", func(s map[string]any) { s["time"] = "2027-02-01T00:00:00+00:00" }, nil, ErrMetadata},
		{"no time", func(s map[string]any) { s["time"] = "__unset" }, nil, ErrMetadata},
		{"names another package", func(s map[string]any) { s["name"] = "evil/monolog" }, nil, ErrMetadata},
		{"version twice", func(s map[string]any) { s["version"] = "v2.9.0" }, nil, ErrMetadata},
		{"redirect elsewhere", nil, func(f *fixture) { f.redirect(monologZipball, "https://evil.example/legacy.zip/"+commit) }, ErrUnsupported},
		{"redirect to another commit", nil, func(f *fixture) {
			f.redirect(monologZipball, "https://codeload.github.com/Seldaek/monolog/legacy.zip/"+strings.Repeat("d", 40))
		}, ErrUnsupported},
		{"redirect to another repository", nil, func(f *fixture) {
			f.redirect(monologZipball, "https://codeload.github.com/Evil/monolog/legacy.zip/"+commit)
		}, ErrUnsupported},
		{"redirect chain", nil, func(f *fixture) { f.redirect(monologLegacy, monologLegacy) }, ErrUnsupported},
		{"unsupported minified", nil, func(f *fixture) {
			f.json(monologP2, map[string]any{"minified": "composer/9", "packages": map[string]any{"monolog/monolog": []any{}}})
		}, ErrMetadata},
		{"repeated member", nil, func(f *fixture) {
			f.body(monologP2, http.StatusOK, []byte(`{"packages":{"monolog/monolog":[]},"packages":{}}`))
		}, ErrMetadata},
		{"another package", nil, func(f *fixture) {
			f.json(monologP2, map[string]any{"packages": map[string]any{"evil/monolog": []any{}}})
		}, ErrMetadata},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := composerFixture(t, tc.mutate)
			if tc.setup != nil {
				tc.setup(f)
			}
			_, err := lookupWith(f, Request{Ecosystem: "composer", Name: "monolog/monolog", Version: "v3.0.0"})
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if strings.Contains(err.Error(), "evil") {
				t.Fatalf("error carries answer content: %v", err)
			}
		})
	}
}

func TestComposerNoStableRelease(t *testing.T) {
	f := newFixture(t)
	f.json(monologP2, map[string]any{"packages": map[string]any{"monolog/monolog": []any{
		map[string]any{"version": "v1.0.0-beta1", "time": "2026-01-01T00:00:00+00:00", "dist": composerDist(monologZipball, commit, "")},
	}}})
	_, err := lookupWith(f, Request{Ecosystem: "composer", Name: "monolog/monolog"})
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("err = %v, want ErrUnsupported", err)
	}
}

func TestRateLimitedPublicOrigin(t *testing.T) {
	for _, c := range []struct {
		url       string
		status    int
		remaining string
		limited   bool
	}{
		{monologP2, 429, "", true},
		{monologZipball, 403, "0", true},
		{monologLegacy, 429, "", true},
		{monologZipball, 403, "", false},
		{monologZipball, 500, "0", false},
	} {
		f := composerFixture(t, nil)
		f.routes[c.url] = func(*http.Request) *http.Response {
			headers := http.Header{}
			headers.Set("X-RateLimit-Remaining", c.remaining)
			return answer(c.status, []byte("upstream diagnostic"), headers)
		}
		_, err := lookupWith(f, Request{Ecosystem: "composer", Name: "monolog/monolog", Version: "v3.0.0"})
		if !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrRateLimited) != c.limited || strings.Contains(err.Error(), "upstream diagnostic") {
			t.Errorf("%d at %s: %v", c.status, c.url, err)
		}
	}
}

func TestComposerNewestSpelledTwice(t *testing.T) {
	f := newFixture(t)
	var list []any
	for _, v := range []string{"v1.0.0", "1.0.0"} {
		list = append(list, map[string]any{"version": v, "version_normalized": "1.0.0.0", "time": "2026-01-01T00:00:00+00:00", "dist": composerDist(monologZipball, commit, "")})
	}
	f.json(monologP2, map[string]any{"packages": map[string]any{"monolog/monolog": list}})
	if _, err := lookupWith(f, Request{Ecosystem: "composer", Name: "monolog/monolog"}); !errors.Is(err, ErrMetadata) {
		t.Fatalf("err = %v, want ErrMetadata", err)
	}
}
