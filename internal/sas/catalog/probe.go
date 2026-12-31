package catalog

import (
	"context"
	"crypto/sha256"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/releases"
)

// Hint is a change detector only. A validator cannot establish publication,
// freshness, or the identity of a particular version.
type Hint struct {
	Validator  [sha256.Size]byte
	RetryAfter int
}

// Probe reads metadata headers for a name on an already checked public list.
// As for collection, never consult a configured registry or follow a redirect.
func Probe(ctx context.Context, ecosystem, name string) (Hint, error) {
	c := newCollector(nil)
	defer c.meta.CloseIdleConnections()
	return c.probe(ctx, ecosystem, name)
}

func (c collector) probe(ctx context.Context, ecosystem, name string) (Hint, error) {
	eco, ok := projectlane.EcosystemOf(ecosystem)
	if ctx == nil || !ok || !eco.ValidName(name) {
		return Hint{}, ErrRequest
	}
	var endpoint string
	switch ecosystem {
	case ecosystemNPM:
		endpoint = npmBase + releases.NPM.Path(name, "")
	case ecosystemComposer:
		endpoint = packagistBase + releases.Packagist.Path(name, "")
	default:
		return Hint{}, ErrRequest
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, endpoint, nil)
	if err != nil {
		return Hint{}, ErrRequest
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := c.meta.Do(req)
	if err != nil {
		return Hint{}, ErrUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return Hint{}, ErrUnlisted
	}
	if resp.StatusCode != http.StatusOK {
		return Hint{RetryAfter: retrySeconds(resp.Header.Get("Retry-After"), time.Now())}, responseError(resp, "registry")
	}
	if len(resp.Header.Values("Content-Range")) != 0 {
		return Hint{}, ErrUnavailable
	}
	// No response text crosses this boundary. Limit noise from varying
	// encodings and mirrors with different levels of ETag support.
	var marker string
	switch tags := resp.Header.Values("ETag"); len(tags) {
	case 1:
		tag := strings.TrimPrefix(tags[0], "W/")
		if len(tag) < 3 || len(tag) > 1024 || tag[0] != '"' || tag[len(tag)-1] != '"' || strings.ContainsAny(tag[1:len(tag)-1], "\" \t") {
			return Hint{}, ErrUnavailable
		}
		marker = tag
	case 0:
		modified, err := http.ParseTime(resp.Header.Get("Last-Modified"))
		if err != nil || len(resp.Header.Values("Last-Modified")) != 1 {
			return Hint{}, ErrUnavailable
		}
		marker = modified.UTC().Format(http.TimeFormat) + "/" + strconv.FormatInt(resp.ContentLength, 10)
	default:
		return Hint{}, ErrUnavailable
	}
	return Hint{Validator: sha256.Sum256([]byte(marker))}, nil
}

func retrySeconds(value string, now time.Time) int {
	const limit = 24 * 60 * 60
	if n, err := strconv.ParseUint(value, 10, 63); err == nil {
		return int(min(n, limit))
	}
	if at, err := http.ParseTime(value); err == nil && at.After(now) {
		return int(min((at.Sub(now)-1)/time.Second+1, limit))
	}
	return 0
}
