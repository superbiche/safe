package catalog

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestProbeFixedMetadataOnly(t *testing.T) {
	for _, tc := range []struct{ eco, name, url string }{
		{"npm", "@openai/codex", codexPackument},
		{"composer", "guzzlehttp/guzzle", "https://repo.packagist.org/p2/guzzlehttp/guzzle.json"},
	} {
		t.Run(tc.eco, func(t *testing.T) {
			f := newFixture(t)
			get := func(header http.Header) Hint {
				t.Helper()
				f.routes[tc.url] = func(req *http.Request) *http.Response {
					if req.Method != "HEAD" || req.Header.Get("Cache-Control") != "no-cache" || req.Body != nil {
						t.Errorf("unexpected probe %s %s", req.Method, req.URL)
					}
					return answer(200, nil, header)
				}
				h, err := newCollector(f).probe(t.Context(), tc.eco, tc.name)
				if err != nil || h == (Hint{}) {
					t.Fatalf("no hint %v %v", h, err)
				}
				return h
			}
			one := get(http.Header{"Etag": {`"one"`}})
			if one != get(http.Header{"Etag": {`W/"one"`}}) || one == get(http.Header{"Etag": {`"two"`}}) {
				t.Fatal("missed a change or inconsistent tag")
			}
			if get(http.Header{"Last-Modified": {now.Format(http.TimeFormat)}}) ==
				get(http.Header{"Last-Modified": {now.Add(time.Minute).Format(http.TimeFormat)}}) {
				t.Fatal("missed changed Last-Modified")
			}
			f.redirect(tc.url, "https://unrelated.invalid")
			if got, err := newCollector(f).probe(t.Context(), tc.eco, tc.name); !errors.Is(err, ErrUnavailable) || got != (Hint{}) {
				t.Errorf("accepted redirect %v %v", got, err)
			}
		})
	}
}

func TestProbeMissingOrAmbiguous(t *testing.T) {
	f := newFixture(t)
	c := newCollector(f)
	for _, status := range []int{404, 410} {
		f.body(codexPackument, status, []byte("absent name"))
		if got, err := c.probe(t.Context(), "npm", "@openai/codex"); !errors.Is(err, ErrUnlisted) || got != (Hint{}) {
			t.Errorf("missing package lost in a general outage %d %v %v", status, got, err)
		}
	}
	for _, h := range []http.Header{
		nil, {"Etag": {""}}, {"Etag": {"untagged"}}, {"Etag": {`"x", "y"`}}, {"Etag": {`"x"`, `"y"`}},
		{"Etag": {`"` + strings.Repeat("x", 1024) + `"`}}, {"Last-Modified": {"bad"}},
		{"Last-Modified": {now.Format(http.TimeFormat), now.Format(http.TimeFormat)}},
		{"Etag": {`"partial"`}, "Content-Range": {"bytes 0-19/500"}},
	} {
		f.routes[codexPackument] = func(*http.Request) *http.Response { return answer(200, nil, h) }
		if got, err := c.probe(t.Context(), "npm", "@openai/codex"); !errors.Is(err, ErrUnavailable) || got != (Hint{}) {
			t.Errorf("accepted ambiguous probe %v %v", got, err)
		}
	}
	f.routes[codexPackument] = func(*http.Request) *http.Response {
		return answer(429, nil, http.Header{"Retry-After": {"120"}})
	}
	if got, err := c.probe(t.Context(), "npm", "@openai/codex"); !errors.Is(err, ErrRateLimited) || got != (Hint{RetryAfter: 120}) {
		t.Errorf("lost rate limit %v %v", got, err)
	}
	if got := retrySeconds(now.Add(time.Minute).Format(http.TimeFormat), now.Add(time.Millisecond)); got != 60 ||
		retrySeconds("9999999", now) != 86400 || retrySeconds("-1", now) != 0 || retrySeconds("bad", now) != 0 {
		t.Fatal("Retry-After not bounded or rounded up")
	}
}

func TestProbeRefusesInvalidRequest(t *testing.T) {
	c := newCollector(newFixture(t))
	for _, pair := range [][2]string{{"go", "a"}, {"npm", "../a"}, {"composer", "a?b"}, {"", "@openai/codex"}} {
		if _, err := c.probe(t.Context(), pair[0], pair[1]); !errors.Is(err, ErrRequest) {
			t.Errorf("accepted %q", pair)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.probe(ctx, "npm", "@openai/codex"); !errors.Is(err, ErrUnavailable) {
		t.Error("canceled request appeared to succeed")
	}
}
