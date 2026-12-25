// Package releases reads when a registry published an exact version. It is the
// publish-time reading of the project lane's cooldown: safe's own reading, kept
// apart from what npm's release-age filter does (the filter is a selection aid on
// the projection's command line; this reading decides).
//
// There is no publish time the lane lets pass unread. A reading accepts ONE
// complete answer: the registry's full metadata document, decoded to its end with
// nothing after it, whose name is the package asked and which lists the version
// asked. The version's time is then its own (`time[version]`); a version the
// document lists without a time of its own is bounded by the document's
// last-modified time (`time.modified`), which no publish time in the document can
// exceed (measured on the public registry: docs/configuration.md). Everything else
// is a Failure, which is missing evidence: the registry unreachable, an error
// status or a redirect, a time or size limit, a reading never attempted, an
// abbreviated or truncated answer, another package's answer, a version the answer
// does not list, a document with no last-modified time.
//
// What a reading is worth rests on three more things:
//
//   - the question goes to the registry the artifact is bound to, over a
//     transport the caller does not steer: no proxy and no redirect (a redirect
//     is an error status), and the TLS roots are the system's, never named by the
//     caller's environment (a program of safe starts from an environment of its own);
//   - the answer is read as a stream and only the fields the reading needs are
//     kept (the name, the time of each version, the names of the versions), so the
//     size of an answer does not set the memory it takes;
//   - a time is cached only after safe itself read it, in the lane's own store
//     under the checks of the recorded lockfiles (see projectlane.PublishCache).
package releases

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Limits of one reading.
const (
	// RequestTimeout bounds one packument request, connection to last byte.
	RequestTimeout = 60 * time.Second
	// MaxPackument is the largest answer read: eight times the largest full document measured on the public
	// registry (31 MiB, `next`; docs/configuration.md). An answer above it is a Failure.
	MaxPackument = 256 << 20
)

// maxPackument is the limit in force (a variable so that a test can lower it).
var maxPackument int64 = MaxPackument

// Query is one exact version whose publish time is wanted, and the registry
// host it was resolved from.
type Query struct {
	Name    string
	Version string
	Host    string
}

// Result is the reading of one query. OK means Published is the version's own
// publish time; with Bounded, the document lists the version without a time of
// its own and Published is the document's last-modified time, an upper bound of
// the version's publish time. Otherwise Failure says why there is no reading.
type Result struct {
	Query
	Published time.Time
	OK        bool
	Bounded   bool
	Failure   string
	Cached    bool
}

// Cache keeps publish times safe itself read, by the source actually asked.
type Cache interface {
	Get(source, name, version string) (time.Time, bool)
	Put(source, name, version string, published time.Time)
}

// Reader reads publish times from registries.
type Reader struct {
	// Client is the HTTP client; nil is NewClient().
	Client *http.Client
	// Cache is consulted before a registry is asked and fed after it answered.
	Cache Cache
	// BaseFor maps a registry host to the base URL its packuments are under.
	// The default is https://<host>.
	BaseFor func(host string) string
	// Parallel bounds the packuments fetched at once (default 8).
	Parallel int
	// Registry is the kind of registry asked; the zero value is npm's.
	Registry Registry
}

// Registry is how one kind of registry says when it published a version.
type Registry struct {
	// Path is where the record of a package is, below the registry's base.
	// Versions with the same path are answered by one request.
	Path func(name, version string) string
	// Parse reads one whole record, given the versions wanted. It fails on
	// anything that is not one complete answer.
	Parse func(r io.Reader, wanted []string) (Document, error)
	// Grows: a published version can still get files (a wheel for one more
	// platform), so the time of its last one is asked again every time.
	Grows bool
	// Nameless: a record does not say which package it is about. The address
	// it was read at is then all that ties it to one.
	Nameless bool
	// List reads every version of a package from one whole answer, nil where
	// safe cannot. ListPath is where that answer is; without it, Path is.
	List     func(r io.Reader) (Document, error)
	ListPath func(name string) string
}

// NPM reads npm's full packument.
var NPM = Registry{Path: func(name, _ string) string { return "/" + escapeName(name) }, Parse: parsePackument,
	List: func(r io.Reader) (Document, error) { return parsePackument(r, nil) }}

func (r *Reader) registry() Registry {
	if r.Registry.Path == nil {
		return NPM
	}
	return r.Registry
}

// NewClient is the client of a reading: no proxy, no redirect, the system's
// TLS roots, a bounded request.
func NewClient() *http.Client {
	return &http.Client{
		Timeout: RequestTimeout,
		Transport: &http.Transport{
			Proxy:               nil,
			TLSClientConfig:     nil,
			MaxIdleConnsPerHost: 8,
			TLSHandshakeTimeout: 20 * time.Second,
			DisableCompression:  false,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (r *Reader) client() *http.Client {
	if r.Client != nil {
		return r.Client
	}
	return NewClient()
}

// Source is the registry a host's packuments are asked of: the key of the cache.
func (r *Reader) Source(host string) string {
	if r.BaseFor != nil {
		return strings.TrimRight(r.BaseFor(host), "/")
	}
	return "https://" + strings.ToLower(host)
}

// Read answers every query. Queries of one (host, name) share one packument;
// the packument is fetched only when some version of it is not cached. A query
// whose packument was never asked because ctx ended first is a Failure.
func (r *Reader) Read(ctx context.Context, queries []Query) []Result {
	results := make([]Result, len(queries))
	type group struct{ source, name, path string }
	pending := map[group][]int{}
	var order []group
	for i, q := range queries {
		results[i] = Result{Query: q}
		source := r.Source(q.Host)
		if r.Cache != nil && !r.registry().Grows {
			if t, ok := r.Cache.Get(source, q.Name, q.Version); ok {
				results[i].Published, results[i].OK, results[i].Cached = t, true, true
				continue
			}
		}
		g := group{source, q.Name, r.registry().Path(q.Name, q.Version)}
		if _, seen := pending[g]; !seen {
			order = append(order, g)
		}
		pending[g] = append(pending[g], i)
	}
	parallel := r.Parallel
	if parallel < 1 {
		parallel = 8
	}
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, g := range order {
		g, indexes := g, pending[g]
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			mu.Lock()
			for _, i := range indexes {
				results[i].Failure = "not attempted: the time limit ran out before this reading started"
			}
			mu.Unlock()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			// all the versions asked of this package are answered by one document
			var wanted []string
			for _, i := range indexes {
				wanted = append(wanted, queries[i].Version)
			}
			doc, failure := r.document(ctx, g.source+g.path, g.name, func(body io.Reader) (Document, error) { return r.registry().Parse(body, wanted) })
			mu.Lock()
			defer mu.Unlock()
			for _, i := range indexes {
				q := queries[i]
				if failure != "" {
					results[i].Failure = failure
					continue
				}
				if !doc.Listed[q.Version] {
					results[i].Failure = "the registry's answer does not list this version"
					continue
				}
				if raw, own := doc.Times[q.Version]; own {
					t, err := time.Parse(time.RFC3339, raw)
					if err != nil {
						results[i].Failure = "the registry's publish time for this version is not a date"
						continue
					}
					results[i].Published, results[i].OK = t.UTC(), true
					if r.Cache != nil && !r.registry().Grows {
						r.Cache.Put(g.source, q.Name, q.Version, t.UTC())
					}
					continue
				}
				if doc.Modified == "" {
					results[i].Failure = "the registry's answer lists this version without a time and carries no last-modified time"
					continue
				}
				t, err := time.Parse(time.RFC3339, doc.Modified)
				if err != nil {
					results[i].Failure = "the registry's last-modified time is not a date"
					continue
				}
				// the version has no time of its own: the last-modified time bounds it (never cached: it moves)
				results[i].Published, results[i].OK, results[i].Bounded = t.UTC(), true, true
			}
		}()
	}
	wg.Wait()
	return results
}

// Every reads all the versions of a package. A registry whose list has no
// publish times leaves Times empty. A non-empty failure says why there is no
// answer.
func (r *Reader) Every(ctx context.Context, name, host string) (Document, string) {
	registry := r.registry()
	if registry.List == nil {
		return Document{}, "safe does not read the list of versions of this registry"
	}
	path := ""
	if registry.ListPath != nil {
		path = registry.ListPath(name)
	} else {
		path = registry.Path(name, "")
	}
	return r.document(ctx, r.Source(host)+path, name, registry.List)
}

// countingReader fails once more than limit bytes were asked of it, so that the
// size limit is told apart from a truncated or malformed answer.
type countingReader struct {
	r     io.Reader
	limit int64
	n     int64
	over  bool
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	if c.n > c.limit {
		c.over = true
		return n, errors.New("size limit")
	}
	return n, err
}

// Document is what a reading keeps of a package's record.
type Document struct {
	Name string
	// Times has the publish time of each version asked, in RFC 3339, and
	// Listed the versions asked that the record has. A list has them all.
	Times  map[string]string
	Listed map[string]bool
	// Withdrawn are the versions of a list that their author took back:
	// deprecated, yanked. Nothing should move to one.
	Withdrawn map[string]bool
	// DistTags maps registry distribution tags (such as "latest") to the
	// version they name, when the registry provides them.
	DistTags map[string]string
	// Modified is when the record last changed, "" when it does not say. No
	// version in it was published later.
	Modified string
}

// document fetches the record of one name and returns what the reading needs
// of it. A non-empty failure says why it is not one complete answer for that
// package.
func (r *Reader) document(ctx context.Context, endpoint, name string, parse func(io.Reader) (Document, error)) (Document, string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return Document{}, "the packument request could not be formed"
	}
	req.Header.Set("Accept", "application/json")
	resp, err := r.client().Do(req)
	if err != nil {
		if ctx.Err() != nil || isTimeout(err) {
			return Document{}, "the time limit ran out while the registry was asked"
		}
		return Document{}, "the registry could not be reached"
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Document{}, fmt.Sprintf("the registry answered HTTP %d", resp.StatusCode)
	}
	counter := &countingReader{r: resp.Body, limit: maxPackument}
	doc, err := parse(counter)
	if err != nil {
		switch {
		case counter.over:
			return Document{}, fmt.Sprintf("the registry's answer is larger than the %d MiB limit", maxPackument>>20)
		case ctx.Err() != nil || isTimeout(err):
			return Document{}, "the time limit ran out while the registry's answer was read"
		}
		return Document{}, "the registry's answer is not one complete full packument (" + err.Error() + ")"
	}
	if doc.Name != name && !r.registry().Nameless {
		return Document{}, "the registry's answer is for another package"
	}
	return doc, ""
}

// parsePackument reads one JSON document as a stream, to its end, keeping only
// the name, the time of each version asked, the last-modified time and which of
// the versions asked are listed: all of them when wanted is nil. A document that
// repeats one of those members, or carries anything after it, is not one
// complete answer.
func parsePackument(r io.Reader, wanted []string) (Document, error) {
	every, want := wanted == nil, map[string]bool{}
	for _, v := range wanted {
		want[v] = true
	}
	doc := Document{Times: map[string]string{}, Listed: map[string]bool{}, Withdrawn: map[string]bool{}, DistTags: map[string]string{}}
	dec := json.NewDecoder(r)
	if err := expectDelim(dec, '{'); err != nil {
		return doc, err
	}
	seen := map[string]bool{}
	for dec.More() {
		keyToken, err := dec.Token()
		if err != nil {
			return doc, err
		}
		key, _ := keyToken.(string)
		switch key {
		case "name", "time", "versions", "dist-tags":
			if seen[key] {
				return doc, fmt.Errorf("member %q is given twice", key)
			}
			seen[key] = true
		}
		switch key {
		case "name":
			if err := dec.Decode(&doc.Name); err != nil {
				return doc, err
			}
		case "dist-tags":
			if err := expectDelim(dec, '{'); err != nil {
				return doc, err
			}
			tags := map[string]bool{}
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return doc, err
				}
				tag, _ := k.(string)
				if tags[tag] {
					return doc, fmt.Errorf("dist-tag %q is given twice", tag)
				}
				tags[tag] = true
				value, err := dec.Token()
				if err != nil {
					return doc, err
				}
				if text, ok := value.(string); ok {
					doc.DistTags[tag] = text
				} else if d, isDelim := value.(json.Delim); isDelim {
					if err := skipRest(dec, d); err != nil {
						return doc, err
					}
				}
			}
			if err := expectDelim(dec, '}'); err != nil {
				return doc, err
			}
		case "time":
			if err := expectDelim(dec, '{'); err != nil {
				return doc, err
			}
			own := map[string]bool{}
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return doc, err
				}
				version, _ := k.(string)
				if own[version] {
					return doc, fmt.Errorf("time %q is given twice", version)
				}
				own[version] = true
				if every || want[version] || version == "modified" {
					value, err := dec.Token()
					if err != nil {
						return doc, err
					}
					text, isText := value.(string)
					if !isText {
						// a value that is not a string is not a time: it stays in the document as text that is not a date
						if d, isDelim := value.(json.Delim); isDelim {
							if err := skipRest(dec, d); err != nil {
								return doc, err
							}
						}
						text = "(not a string)"
					}
					if version == "modified" {
						doc.Modified = text
					} else {
						doc.Times[version] = text
					}
					continue
				}
				if err := skipValue(dec); err != nil {
					return doc, err
				}
			}
			if err := expectDelim(dec, '}'); err != nil {
				return doc, err
			}
		case "versions":
			if err := expectDelim(dec, '{'); err != nil {
				return doc, err
			}
			listed := map[string]bool{}
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return doc, err
				}
				version, _ := k.(string)
				if listed[version] {
					return doc, fmt.Errorf("version %q is listed twice", version)
				}
				listed[version] = true
				if every {
					doc.Listed[version] = true
					if doc.Withdrawn[version], err = deprecated(dec); err != nil {
						return doc, err
					}
					continue
				}
				if want[version] {
					doc.Listed[version] = true
				}
				if err := skipValue(dec); err != nil {
					return doc, err
				}
			}
			if err := expectDelim(dec, '}'); err != nil {
				return doc, err
			}
		default:
			if err := skipValue(dec); err != nil {
				return doc, err
			}
		}
	}
	if err := expectDelim(dec, '}'); err != nil {
		return doc, err
	}
	// nothing may follow the document
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return doc, errors.New("data follows the document")
		}
		return doc, err
	}
	if !seen["name"] || !seen["versions"] {
		return doc, errors.New("the document has no name or no versions (an abbreviated or other answer)")
	}
	return doc, nil
}

// deprecated reads one version's manifest for the word of its author.
func deprecated(dec *json.Decoder) (said bool, err error) {
	token, err := dec.Token()
	if err != nil {
		return false, err
	}
	if open, ok := token.(json.Delim); !ok {
		return false, nil
	} else if open != '{' {
		return false, skipRest(dec, open)
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return said, err
		}
		if key != "deprecated" {
			if err := skipValue(dec); err != nil {
				return said, err
			}
			continue
		}
		var why any
		if err := dec.Decode(&why); err != nil {
			return said, err
		}
		said = why != nil && why != "" && why != false
	}
	return said, expectDelim(dec, '}')
}

func expectDelim(dec *json.Decoder, want json.Delim) error {
	token, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := token.(json.Delim); !ok || d != want {
		return fmt.Errorf("expected %q", string(want))
	}
	return nil
}

// skipValue reads one value (a scalar, or an object or array to its close) and keeps nothing of it.
func skipValue(dec *json.Decoder) error {
	token, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := token.(json.Delim); ok {
		return skipRest(dec, d)
	}
	return nil
}

// skipRest reads the rest of an object or array whose opening delimiter was just read.
func skipRest(dec *json.Decoder, open json.Delim) error {
	depth := 1
	for depth > 0 {
		token, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := token.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
			case '}', ']':
				depth--
			}
		}
	}
	return nil
}

func isTimeout(err error) bool {
	var timeout interface{ Timeout() bool }
	return errors.As(err, &timeout) && timeout.Timeout()
}

// escapeName is how the registry spells a name in a path: a scoped name keeps
// its `@` and writes its slash as %2F.
func escapeName(name string) string {
	return strings.ReplaceAll(url.PathEscape(name), "%40", "@")
}
