package catalog

import (
	"context"
	"net/url"
	"strings"

	"github.com/superbiche/safe/internal/projectlane"
)

// PackagistAdvisories makes one anonymous request for a public list. The
// caller has already checked every name against private registries. No
// local path, release number, credential or registry override is sent.
func PackagistAdvisories(ctx context.Context, names []string) ([]byte, error) {
	c := newCollector(nil)
	defer c.meta.CloseIdleConnections()
	return c.advisories(ctx, names)
}

func (c collector) advisories(ctx context.Context, names []string) ([]byte, error) {
	if len(names) == 0 {
		return nil, ErrRequest
	}
	eco, _ := projectlane.EcosystemOf(ecosystemComposer)
	q := url.Values{}
	for _, name := range names {
		if !eco.ValidName(name) || name != strings.ToLower(name) {
			return nil, ErrRequest
		}
		q.Add("packages[]", name)
	}
	const endpoint = "https://packagist.org/api/security-advisories/?"
	return c.fetchLimited(ctx, endpoint+q.Encode(), "Packagist advisories", 2<<20)
}
