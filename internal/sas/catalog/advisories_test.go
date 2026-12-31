package catalog

import (
	"errors"
	"net/http"
	"testing"
)

func TestAnonymousPackagistBatch(t *testing.T) {
	f := newFixture(t)
	c := newCollector(f)
	names := []string{"example/one", "example/two"}
	for _, bad := range [][]string{nil, {"Example/One"}, {"example/one", "private/?key"}} {
		if _, err := c.advisories(t.Context(), bad); !errors.Is(err, ErrRequest) {
			t.Fatal(err)
		}
	}
	if len(f.asked) != 0 {
		t.Fatal("request before validation")
	}
	const endpoint = "https://packagist.org/api/security-advisories/?packages%5B%5D=example%2Fone&packages%5B%5D=example%2Ftwo"
	f.routes[endpoint] = func(r *http.Request) *http.Response {
		if r.Method != "GET" || r.Body != nil {
			t.Errorf("unexpected request %s", r.Method)
		}
		return answer(200, []byte("{}"), nil)
	}
	if raw, err := c.advisories(t.Context(), names); err != nil || string(raw) != "{}" {
		t.Fatal(err)
	}
	f.redirect(endpoint, "https://other.invalid/")
	if _, err := c.advisories(t.Context(), names); err == nil {
		t.Fatal("accepted redirect")
	}
	f.body(endpoint, 200, make([]byte, 2<<20+1))
	if _, err := c.advisories(t.Context(), names); err == nil {
		t.Fatal("accepted oversized input")
	}
	f.body(endpoint, 429, nil)
	if _, err := c.advisories(t.Context(), names); !errors.Is(err, ErrRateLimited) {
		t.Fatal(err)
	}
}
