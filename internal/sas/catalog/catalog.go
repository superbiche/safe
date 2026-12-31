// Package catalog collects what a fixed public registry publishes for one exact
// release: the artifact's canonical address, the digest the registry declares,
// the digests of the bytes it actually serves, and the registry's publish time.
//
// It is a collector for Sas (docs/maps/safe-lanes.md, "Sas and Relais"), and
// nothing more: it grants no trust, signs nothing, and decides no install. The
// archive is streamed once through hash functions. An explicit staging
// directory can retain Composer archives. Nothing is extracted or run.
//
// The caller checks the private-origin policy first and asks only for exact
// public names. The collector still validates every request and every answer:
//
//   - the registries are fixed (registry.npmjs.org, repo.packagist.org), asked
//     over a transport the environment does not steer (no proxy, no
//     credentials) with bounded time and size;
//   - an answer is accepted only when it is one complete document about the
//     package asked, with no repeated member;
//   - npm: the tarball is the canonical one of the public registry and its SRI
//     sha512 matches the bytes served;
//   - Composer: the archive is a GitHub zipball pinned to the commit the
//     registry names, reached only through GitHub's own archive redirect;
//   - anything else (unsupported metadata or source, an ambiguous or future
//     answer, a malformed digest) is an error, never a guess.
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
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/releases"
	"github.com/superbiche/safe/internal/strictjson"
)

// Limits of one lookup.
const (
	// metadataTimeout bounds each metadata request, connection to last byte.
	metadataTimeout = releases.RequestTimeout
	// archiveTimeout bounds the archive download, redirects included.
	archiveTimeout = 10 * time.Minute
)

// Sizes are variables so that a test can lower them.
var (
	// maxArchive is the largest archive streamed; a larger one is an error.
	maxArchive int64 = 512 << 20
	// maxManifest bounds an npm version manifest and a Packagist document.
	maxManifest int64 = 64 << 20
)

const (
	ecosystemNPM      = "npm"
	ecosystemComposer = "composer"

	npmBase       = "https://" + releases.NPMHost
	packagistBase = "https://" + releases.PackagistHost
	timeLayout    = "2006-01-02T15:04:05Z"
)

// Errors a lookup wraps; test them with errors.Is.
var (
	// ErrRequest: the request itself is not a valid exact public identity.
	ErrRequest = errors.New("invalid catalog request")
	// ErrUnavailable: a registry or archive host could not give a complete answer.
	ErrUnavailable = errors.New("registry answer unavailable")
	// ErrRateLimited distinguishes an explicit quota response from a generic
	// outage or an ordinary access denial. Never retry it during this batch.
	ErrRateLimited = fmt.Errorf("%w: rate limited", ErrUnavailable)
	// ErrMetadata: the registry's answer is malformed, ambiguous, for another
	// package, or does not establish the release (unlisted, no time, future).
	ErrMetadata = errors.New("registry metadata refused")
	// ErrUnlisted is a successful metadata lookup with the requested
	// version still absent, distinct from a network or parsing failure.
	ErrUnlisted = fmt.Errorf("%w: release not listed", ErrMetadata)
	// ErrUnsupported: the release exists but the collector does not handle it
	// (no eligible stable release, a deprecated version, an unsupported source
	// or digest kind).
	ErrUnsupported = errors.New("release not supported by the collector")
	// ErrPlatform: a watched executable's target cannot be established.
	ErrPlatform = errors.New("npm target platform unverified")
	// ErrIntegrity: the bytes served do not match the digest the registry declares.
	ErrIntegrity = errors.New("archive integrity mismatch")
)

// Request names one public release. Version empty means the newest stable
// release before any age filtering; otherwise it is the exact version.
type Request struct {
	Ecosystem string
	Name      string
	Version   string
	// NPMPlatform constrains an explicitly watched launcher or companion.
	// Ordinary archive collection is independent of the target.
	NPMPlatform string
}

// Release is what the public registry publishes for one exact release.
// Source is the canonical original artifact URL as a lockfile records it.
// Integrity is the registry's digest in the lockfile's own form (npm's SRI
// sha512, Composer's "shasum:<sha1 hex>", calculated from the bytes and checked
// against the registry's shasum when it gives one). SHA256 is the lower-case
// hex SHA-256 of the archive bytes. PublishedAt is the registry's publish time,
// UTC, RFC 3339 to the second.
type Release struct {
	Ecosystem   string `json:"ecosystem"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	Source      string `json:"source"`
	Integrity   string `json:"integrity"`
	SHA256      string `json:"sha256"`
	PublishedAt string `json:"published_at"`
}

// Lookup collects the release a request names from its public registry.
func Lookup(ctx context.Context, req Request, now time.Time) (Release, error) {
	return LookupStaged(ctx, req, now, nil)
}

// collector holds the two clients of a lookup: metadata never follows a
// redirect; the archive client follows only the redirects its policy allows.
type collector struct {
	meta    *http.Client
	archive *http.Client
	stage   io.Writer
	npmPins func(json.RawMessage)
}

// LookupNPMOptionals reads approved optional dependency specs from the same
// version manifest used to check the parent tarball. Empty entries mean no
// exact pin for that registry name and install key. The caller still has to
// collect and verify each such archive independently.
func LookupNPMOptionals(ctx context.Context, req Request, now time.Time, requested []NPMOptional) (Release, []string, error) {
	c := newCollector(nil)
	defer c.meta.CloseIdleConnections()
	defer c.archive.CloseIdleConnections()
	return c.withOptionals(ctx, req, now, requested)
}

func (c collector) withOptionals(ctx context.Context, req Request, now time.Time, requested []NPMOptional) (Release, []string, error) {
	if req.Ecosystem != ecosystemNPM {
		return Release{}, nil, ErrRequest
	}
	var pins []string
	c.npmPins = func(raw json.RawMessage) { pins = optionalPins(raw, requested) }
	release, err := c.lookup(ctx, req, now)
	return release, pins, err
}

// newCollector builds the clients over transport, nil for the default one: no
// proxy, no compression negotiated for archives, bounded handshakes.
func newCollector(transport http.RoundTripper) collector {
	metaTransport, archiveTransport := transport, transport
	if transport == nil {
		metaTransport = &http.Transport{Proxy: nil, TLSHandshakeTimeout: 20 * time.Second, ResponseHeaderTimeout: metadataTimeout, ForceAttemptHTTP2: true}
		archiveTransport = &http.Transport{Proxy: nil, TLSHandshakeTimeout: 20 * time.Second, ResponseHeaderTimeout: metadataTimeout, ForceAttemptHTTP2: true,
			// the digest is of the bytes served, never of a decoded copy
			DisableCompression: true}
	}
	return collector{
		meta: &http.Client{Timeout: metadataTimeout, Transport: metaTransport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		archive: &http.Client{Transport: archiveTransport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
}

func fail(kind error, format string, args ...any) error {
	return fmt.Errorf("%w: %s", kind, fmt.Sprintf(format, args...))
}

func (c collector) lookup(ctx context.Context, req Request, now time.Time) (Release, error) {
	if ctx == nil {
		return Release{}, fail(ErrRequest, "no context")
	}
	if now.IsZero() {
		return Release{}, fail(ErrRequest, "no reference time")
	}
	eco, ok := projectlane.EcosystemOf(req.Ecosystem)
	if req.Ecosystem == "" || !ok {
		return Release{}, fail(ErrRequest, "unsupported ecosystem")
	}
	switch req.Ecosystem {
	case ecosystemNPM:
		if !eco.ValidName(req.Name) || req.Version != "" && !eco.ValidVersion(req.Version) {
			return Release{}, fail(ErrRequest, "not an exact npm identity")
		}
		return c.npm(ctx, eco, req, now)
	case ecosystemComposer:
		if !eco.ValidName(req.Name) || req.Version != "" && (!eco.ValidVersion(req.Version) || projectlane.ComposerBranch(req.Version)) {
			return Release{}, fail(ErrRequest, "not an exact Composer release identity")
		}
		return c.composer(ctx, eco, req, now)
	}
	return Release{}, fail(ErrRequest, "unsupported ecosystem")
}

// choose picks the version of a complete version list: the exact one asked,
// or the newest stable non-withdrawn one (never a prerelease or a deprecated
// release) with no age filter.
func choose(doc releases.Document, eco projectlane.Ecosystem, asked string, now time.Time, opts projectlane.LatestOptions) (string, error) {
	if asked != "" {
		if !doc.Listed[asked] {
			return "", fail(ErrUnlisted, "the registry does not list %s", asked)
		}
		if doc.Withdrawn[asked] {
			return "", fail(ErrUnsupported, "%s is deprecated by its author", asked)
		}
		return asked, nil
	}
	res := projectlane.TranslateLatestOptions(doc, eco, now, 0, "", opts)
	switch {
	case res.Missing != "":
		// the reason quotes the registry's text, which an error does not carry
		return "", fail(ErrMetadata, "the registry does not establish the newest stable release")
	case res.Version == "":
		return "", fail(ErrUnsupported, "no eligible stable release")
	}
	return res.Version, nil
}

// published reads a version's own publish time: never a bound, never a future one.
func published(doc releases.Document, version string, now time.Time) (string, error) {
	raw, own := doc.Times[version]
	if !own {
		return "", fail(ErrMetadata, "the registry gives no publish time of its own for %s", version)
	}
	at, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return "", fail(ErrMetadata, "the publish time of %s is not a date", version)
	}
	if at.After(now) {
		return "", fail(ErrMetadata, "the publish time of %s is in the future", version)
	}
	return at.UTC().Format(timeLayout), nil
}

// sha1Hex is the form of a registry's shasum.
var sha1Hex = regexp.MustCompile(`\A[0-9a-f]{40}\z`)

// --- npm ---

func (c collector) npm(ctx context.Context, eco projectlane.Ecosystem, req Request, now time.Time) (Release, error) {
	mctx, cancel := context.WithTimeout(ctx, metadataTimeout)
	reader := releases.Reader{Client: c.meta, BaseFor: func(string) string { return npmBase }}
	doc, failure := reader.Every(mctx, req.Name, releases.NPMHost)
	cancel()
	if failure != "" {
		// what follows the reason in parentheses can quote the registry's text
		failure, _, _ = strings.Cut(failure, " (")
		return Release{}, fail(ErrUnavailable, "npm packument of %s: %s", req.Name, failure)
	}
	version, err := choose(doc, eco, req.Version, now, projectlane.LatestOptions{})
	if err != nil {
		return Release{}, err
	}
	when, err := published(doc, version, now)
	if err != nil {
		return Release{}, err
	}

	raw, err := c.fetch(ctx, npmBase+releases.NPM.Path(req.Name, "")+"/"+url.PathEscape(version), "npm version manifest")
	if err != nil {
		return Release{}, err
	}
	manifest, err := parseManifest(raw, req.NPMPlatform)
	if err != nil {
		return Release{}, err
	}
	if manifest.Name != req.Name || manifest.Version != version {
		return Release{}, fail(ErrMetadata, "the npm version manifest is for another release")
	}
	tarball := npmTarball(req.Name, version)
	if manifest.Dist.Tarball != tarball {
		return Release{}, fail(ErrUnsupported, "the tarball is not the public registry's canonical one")
	}
	want, err := sri512(manifest.Dist.Integrity)
	if err != nil {
		return Release{}, err
	}
	if manifest.Dist.Shasum != "" && !sha1Hex.MatchString(manifest.Dist.Shasum) {
		return Release{}, fail(ErrMetadata, "the npm shasum is malformed")
	}

	sums, err := c.digest(ctx, tarball, noRedirect)
	if err != nil {
		return Release{}, err
	}
	if !bytes.Equal(sums.sha512, want) {
		return Release{}, fail(ErrIntegrity, "the tarball's sha512 differs from the registry's integrity")
	}
	if manifest.Dist.Shasum != "" && hex.EncodeToString(sums.sha1) != manifest.Dist.Shasum {
		return Release{}, fail(ErrIntegrity, "the tarball's sha1 differs from the registry's shasum")
	}
	if c.npmPins != nil {
		c.npmPins(manifest.optional)
	}
	return Release{
		Ecosystem: ecosystemNPM, Name: req.Name, Version: version, Source: tarball,
		Integrity:   "sha512-" + base64.StdEncoding.EncodeToString(want),
		SHA256:      hex.EncodeToString(sums.sha256),
		PublishedAt: when,
	}, nil
}

type npmManifest struct {
	optional json.RawMessage
	Name     string `json:"name"`
	Version  string `json:"version"`
	Dist     struct {
		Tarball   string `json:"tarball"`
		Integrity string `json:"integrity"`
		Shasum    string `json:"shasum"`
	} `json:"dist"`
}

// parseManifest reads a version manifest, whose member names are exact.
func parseManifest(raw []byte, platform string) (npmManifest, error) {
	var manifest npmManifest
	var dist map[string]json.RawMessage
	root, err := strictjson.ParseObject(raw)
	if err != nil || json.Unmarshal(root["dist"], &dist) != nil ||
		strictjson.RejectVariants(root, "name", "version", "dist") != nil ||
		strictjson.RejectVariants(dist, "tarball", "integrity", "shasum") != nil ||
		json.Unmarshal(raw, &manifest) != nil {
		return npmManifest{}, fail(ErrMetadata, "the npm version manifest is not one complete document")
	}
	if platform != "" && (strictjson.RejectVariants(root, "os", "cpu", "libc") != nil ||
		!projectlane.NPMPlatformMatches(platform, root["os"], root["cpu"], root["libc"])) {
		return npmManifest{}, ErrPlatform
	}
	manifest.optional = optionalSection(root)
	return manifest, nil
}

// npmTarball is the public registry's canonical tarball of name@version.
func npmTarball(name, version string) string {
	unscoped := name
	if i := strings.LastIndex(name, "/"); i >= 0 {
		unscoped = name[i+1:]
	}
	return npmBase + "/" + name + "/-/" + unscoped + "-" + version + ".tgz"
}

// sri512 reads an SRI integrity that is exactly one padded sha512 token.
func sri512(integrity string) ([]byte, error) {
	algorithm, digest, ok := strings.Cut(integrity, "-")
	if !ok || strings.ContainsAny(integrity, " \t\r\n?") {
		return nil, fail(ErrMetadata, "the npm integrity is not one SRI token")
	}
	if algorithm != "sha512" {
		return nil, fail(ErrUnsupported, "the npm integrity is not sha512")
	}
	sum, err := base64.StdEncoding.DecodeString(digest)
	if err != nil || len(sum) != sha512.Size {
		return nil, fail(ErrMetadata, "the npm integrity's sha512 is malformed")
	}
	return sum, nil
}

// --- Composer ---

var githubZipball = regexp.MustCompile(`\Ahttps://api\.github\.com/repos/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/zipball/([0-9a-f]{40})\z`)

func (c collector) composer(ctx context.Context, eco projectlane.Ecosystem, req Request, now time.Time) (Release, error) {
	raw, err := c.fetch(ctx, packagistBase+"/p2/"+req.Name+".json", "Packagist metadata")
	if err != nil {
		return Release{}, err
	}
	root, err := strictjson.ParseObject(raw)
	if err != nil || strictjson.RejectVariants(root, "packages", "minified") != nil {
		return Release{}, fail(ErrMetadata, "the Packagist metadata is not one complete document")
	}
	doc, err := releases.Packagist.List(bytes.NewReader(raw))
	if err != nil {
		return Release{}, fail(ErrMetadata, "the Packagist metadata is not readable")
	}
	if doc.Name != req.Name {
		return Release{}, fail(ErrMetadata, "the Packagist metadata is for another package")
	}
	entries, err := packagistEntries(raw, req.Name)
	if err != nil {
		return Release{}, err
	}
	version, err := choose(doc, eco, req.Version, now, projectlane.LatestOptions{Untagged: true})
	if err != nil {
		return Release{}, err
	}
	when, err := published(doc, version, now)
	if err != nil {
		return Release{}, err
	}
	entry, ok := entries[version]
	if !ok {
		return Release{}, fail(ErrMetadata, "the Packagist metadata does not list %s", version)
	}
	dist, _ := entry["dist"].(map[string]any)
	if dist == nil {
		return Release{}, fail(ErrUnsupported, "%s has no dist archive", version)
	}
	kind, _ := dist["type"].(string)
	source, _ := dist["url"].(string)
	reference, _ := dist["reference"].(string)
	declared := ""
	if shasum, has := dist["shasum"]; has && shasum != nil {
		text, isText := shasum.(string)
		if !isText || text != "" && !sha1Hex.MatchString(text) {
			return Release{}, fail(ErrMetadata, "the dist shasum is malformed")
		}
		declared = text
	}
	if kind != "zip" {
		return Release{}, fail(ErrUnsupported, "the dist archive is not a zip")
	}
	match := githubZipball.FindStringSubmatch(source)
	if match == nil {
		return Release{}, fail(ErrUnsupported, "the dist archive is not a pinned GitHub zipball")
	}
	if reference != match[3] {
		return Release{}, fail(ErrMetadata, "the dist reference differs from the archive's pinned revision")
	}

	sums, err := c.digest(ctx, source, githubArchive(match[1], match[2], match[3]))
	if err != nil {
		return Release{}, err
	}
	sha1hex := hex.EncodeToString(sums.sha1)
	if declared != "" && declared != sha1hex {
		return Release{}, fail(ErrIntegrity, "the archive's sha1 differs from the registry's shasum")
	}
	return Release{
		Ecosystem: ecosystemComposer, Name: req.Name, Version: version, Source: source,
		Integrity:   "shasum:" + sha1hex,
		SHA256:      hex.EncodeToString(sums.sha256),
		PublishedAt: when,
	}, nil
}

// packagistEntries expands a Packagist v2 document (full or composer/2.0
// minified) into one record per version. A version given twice (in two spellings
// included: v1.0.0 and 1.0.0 normalize to one release), or a record
// naming another package, makes the whole document ambiguous.
func packagistEntries(raw []byte, name string) (map[string]map[string]any, error) {
	var root struct {
		Packages map[string][]map[string]any `json:"packages"`
		Minified string                      `json:"minified"`
	}
	if json.Unmarshal(raw, &root) != nil || len(root.Packages) != 1 {
		return nil, fail(ErrMetadata, "the Packagist metadata is not the record of one package")
	}
	if root.Minified != "" && root.Minified != "composer/2.0" {
		return nil, fail(ErrUnsupported, "unsupported Packagist minified format")
	}
	list, ok := root.Packages[name]
	if !ok {
		return nil, fail(ErrMetadata, "the Packagist metadata is for another package")
	}
	entries, normals := map[string]map[string]any{}, map[string]bool{}
	whole := map[string]any{}
	for _, entry := range list {
		if root.Minified == "" {
			whole = map[string]any{}
		}
		maps.Copy(whole, entry)
		maps.DeleteFunc(whole, func(_ string, v any) bool { return v == "__unset" })
		version, _ := whole["version"].(string)
		if version == "" {
			return nil, fail(ErrMetadata, "a Packagist release has no version")
		}
		if named, has := whole["name"]; has && named != name {
			return nil, fail(ErrMetadata, "a Packagist release names another package")
		}
		normal, _ := whole["version_normalized"].(string)
		if _, twice := entries[version]; twice || normal != "" && normals[normal] {
			return nil, fail(ErrMetadata, "the Packagist metadata lists a release twice")
		}
		normals[normal] = true
		entries[version] = maps.Clone(whole)
	}
	return entries, nil
}

// --- transport ---

// redirectPolicy says whether a redirect to next may be followed, given the
// requests already made (via[0] is the first).
type redirectPolicy func(next *url.URL, via int) bool

func noRedirect(*url.URL, int) bool { return false }

// githubArchive follows GitHub's zipball redirect once, to the codeload archive
// of the same repository at the same commit.
func githubArchive(owner, repo, commit string) redirectPolicy {
	return func(next *url.URL, via int) bool {
		if via != 1 || next.Scheme != "https" || next.Host != "codeload.github.com" || next.User != nil ||
			next.RawQuery != "" || next.Fragment != "" || next.RawPath != "" {
			return false
		}
		parts := strings.Split(strings.TrimPrefix(next.Path, "/"), "/")
		return len(parts) == 4 && strings.EqualFold(parts[0], owner) && strings.EqualFold(parts[1], repo) &&
			parts[2] == "legacy.zip" && parts[3] == commit
	}
}

// fetch reads one bounded metadata answer with HTTP 200 and no redirect.
func (c collector) fetch(ctx context.Context, endpoint, what string) ([]byte, error) {
	return c.fetchLimited(ctx, endpoint, what, maxManifest)
}

func (c collector) fetchLimited(ctx context.Context, endpoint, what string, limit int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, metadataTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fail(ErrRequest, "the %s request could not be formed", what)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.meta.Do(req)
	if err != nil {
		return nil, unreachable(ctx, what)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, responseError(resp, what)
	}
	if len(resp.Header.Values("Content-Range")) != 0 {
		return nil, fail(ErrUnavailable, "the %s served a range instead of a whole document", what)
	}
	// Go already removes the encoding field after decoding requested gzip.
	encodings := resp.Header.Values("Content-Encoding")
	if len(encodings) > 1 || len(encodings) == 1 && encodings[0] != "identity" {
		return nil, fail(ErrUnavailable, "the %s served an unexpected encoding", what)
	}
	raw, err := readBounded(resp, limit)
	if err != nil {
		return nil, bodyFailure(ctx, err, what)
	}
	return raw, nil
}

func responseError(resp *http.Response, what string) error {
	if resp.StatusCode == http.StatusTooManyRequests ||
		resp.StatusCode == http.StatusForbidden && resp.Header.Get("X-RateLimit-Remaining") == "0" {
		return ErrRateLimited
	}
	return fail(ErrUnavailable, "the %s answered HTTP %d", what, resp.StatusCode)
}

type sums struct{ sha1, sha256, sha512 []byte }

var errTooLarge = errors.New("size limit")

// digest streams an archive once. The optional writer is private to one lookup.
func (c collector) digest(ctx context.Context, source string, policy redirectPolicy) (sums, error) {
	actx, cancel := context.WithTimeout(ctx, archiveTimeout)
	defer cancel()
	target := source
	for via := 0; ; via++ {
		req, err := http.NewRequestWithContext(actx, http.MethodGet, target, nil)
		if err != nil {
			return sums{}, fail(ErrRequest, "the archive request could not be formed")
		}
		resp, err := c.archive.Do(req)
		if err != nil {
			return sums{}, unreachable(actx, "archive host")
		}
		switch {
		case resp.StatusCode == http.StatusOK:
			defer resp.Body.Close()
			if len(resp.Header.Values("Content-Range")) != 0 {
				return sums{}, fail(ErrUnavailable, "the archive host served a range instead of a whole archive")
			}
			if len(resp.Header.Values("Content-Encoding")) != 0 {
				return sums{}, fail(ErrUnsupported, "the archive host served an encoded copy of the archive")
			}
			if resp.ContentLength > maxArchive {
				return sums{}, fail(ErrUnavailable, "the archive is larger than the %d MiB limit", maxArchive>>20)
			}
			h1, h256, h512 := sha1.New(), sha256.New(), sha512.New()
			writers := []io.Writer{h1, h256, h512}
			if c.stage != nil {
				writers = append(writers, c.stage)
			}
			limited := &io.LimitedReader{R: resp.Body, N: maxArchive + 1}
			n, err := io.Copy(io.MultiWriter(writers...), limited)
			if err != nil {
				return sums{}, bodyFailure(actx, err, "archive")
			}
			if n > maxArchive {
				return sums{}, bodyFailure(actx, errTooLarge, "archive")
			}
			if n == 0 {
				return sums{}, fail(ErrIntegrity, "empty archive")
			}
			return sums{h1.Sum(nil), h256.Sum(nil), h512.Sum(nil)}, nil
		case resp.StatusCode >= 300 && resp.StatusCode < 400:
			location := resp.Header.Get("Location")
			resp.Body.Close()
			next, err := url.Parse(location)
			if location == "" || err != nil || !next.IsAbs() || !policy(next, via+1) {
				return sums{}, fail(ErrUnsupported, "the archive host redirected outside the allowed archive location")
			}
			target = next.String()
		default:
			resp.Body.Close()
			return sums{}, responseError(resp, "archive host")
		}
	}
}

func readBounded(resp *http.Response, limit int64) ([]byte, error) {
	if resp.ContentLength > limit {
		return nil, errTooLarge
	}
	var buf bytes.Buffer
	if err := copyBounded(&buf, resp.Body, limit); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func copyBounded(w io.Writer, r io.Reader, limit int64) error {
	n, err := io.Copy(w, io.LimitReader(r, limit+1))
	if err != nil {
		return err
	}
	if n > limit {
		return errTooLarge
	}
	return nil
}

func unreachable(ctx context.Context, what string) error {
	if ctx.Err() != nil {
		return fail(ErrUnavailable, "the time limit ran out or the lookup was cancelled while the %s was asked", what)
	}
	return fail(ErrUnavailable, "the %s could not be reached", what)
}

func bodyFailure(ctx context.Context, err error, what string) error {
	switch {
	case errors.Is(err, errTooLarge):
		return fail(ErrUnavailable, "the %s answer is larger than the collector's limit", what)
	case ctx.Err() != nil:
		return fail(ErrUnavailable, "the time limit ran out or the lookup was cancelled while the %s answer was read", what)
	}
	return fail(ErrUnavailable, "the %s answer was cut short", what)
}
