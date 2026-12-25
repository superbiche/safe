package treescan

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/auditcli"
	"github.com/superbiche/safe/internal/auditmachine"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/seam"
)

// indicators is what an ioc search looks for: the operator's own document, or
// one made from an advisory.
type indicators struct {
	ID       string `json:"id"`
	Packages []struct {
		Name string `json:"name"`
	} `json:"packages"`
	Files     []string `json:"files"`
	Strings   []string `json:"strings"`
	Processes []string `json:"processes"`
}

// iocHits are lines as grep prints them.
type iocHits struct {
	Machine   string   `json:"machine"`
	Timestamp string   `json:"timestamp"`
	Packages  []string `json:"package_hits"`
	Files     []string `json:"file_hits"`
	Strings   []string `json:"string_hits"`
	Processes []string `json:"process_hits"`
}

const isoSeconds = "2006-01-02T15:04:05-07:00"

// IOC looks for the traces of one compromise on the machines: packages in
// lockfiles, file names, text in files, processes.
func IOC(h *host.Host, args []string) int {
	return start(h, func(r *run) error {
		if _, err := auditcli.ParseIOC(args); err != nil {
			return err
		}
		var list, ident, since, root string
		var selectors []string
		update := false
		for i := 0; i < len(args); i++ {
			switch arg := args[i]; arg {
			case "--update":
				update = true
			case "--all":
				selectors = append(selectors, arg)
			case "--machine":
				i++
				selectors = append(selectors, arg, args[i])
			case "--list", "--since", "--root":
				i++
				*map[string]*string{"--list": &list, "--since": &since, "--root": &root}[arg] = args[i]
			default:
				ident = arg
			}
		}
		var targets []auditmachine.Machine
		if !update || len(selectors) > 0 {
			var err error
			if targets, err = auditmachine.Select(r.machinesFile(), selectors); err != nil {
				return err
			}
			if err := r.checkHosts(targets); err != nil {
				return err
			}
		}
		var doc []byte
		var err error
		switch {
		case update:
			if doc, err = r.updateCatalog(since, len(targets) == 0); err != nil || len(targets) == 0 {
				return err
			}
			ident = "cisa-kev"
		case list != "":
			if doc, err = os.ReadFile(list); err != nil {
				return fmt.Errorf("cannot read the indicators in %s", list)
			}
		case ident == "":
			return errors.New("usage: safe audit ioc <identifier> [--all|--machine ...]")
		default:
			if doc, err = r.indicatorsOf(ident); err != nil {
				return err
			}
		}
		var search indicators
		if err := json.Unmarshal(doc, &search); err != nil {
			return errors.New("the indicators are not a JSON document of the expected shape")
		}
		if list != "" {
			ident = cmp.Or(search.ID, "custom-ioc")
		}
		return r.search(ident, doc, &search, targets, root)
	})
}

func (r *run) search(ident string, doc []byte, search *indicators, targets []auditmachine.Machine, root string) error {
	scans := []iocHits{}
	for _, m := range targets {
		var hits iocHits
		if m.Kind == "ssh" {
			o, err := r.remote(m)
			if err == nil {
				err = o.ask(order{Op: "indicators", Target: root, Indicators: search}, &hits)
			}
			if err != nil {
				return fmt.Errorf("%s: this machine was not searched: %v", m.Name, err)
			}
		} else {
			var err error
			if hits, err = search.search(r.ctx, r.h, cmp.Or(root, r.h.Roots.Home)); err != nil && r.ctx.Err() == nil {
				return fmt.Errorf("%s: this machine was not searched: %w", m.Name, err)
			}
		}
		if r.ctx.Err() != nil {
			return r.ctx.Err()
		}
		hits.Machine, hits.Timestamp = m.Name, time.Now().Format(isoSeconds)
		scans = append(scans, hits)
	}
	name := strings.NewReplacer("@", "_at_", "/", "_", ":", "_", " ", "_").Replace(ident)
	path := filepath.Join(r.data, "ioc", time.Now().Format(time.DateOnly)+"-"+name+".json")
	err := writeJSON(path, struct {
		Timestamp  string          `json:"timestamp"`
		Identifier string          `json:"identifier"`
		IOC        json.RawMessage `json:"ioc"`
		Scans      []iocHits       `json:"scans"`
	}{time.Now().Format(isoSeconds), ident, doc, scans})
	if err != nil {
		return fmt.Errorf("cannot write the search result to %s", path)
	}
	_, err = fmt.Fprintln(r.h.Stdout, path)
	return err
}

func writeJSON(path string, doc any) error {
	var text bytes.Buffer
	encoder := json.NewEncoder(&text)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(doc); err != nil {
		return err
	}
	return replaceFile(path, text.Bytes())
}

// replaceFile never shows a reader a part of a file.
func replaceFile(path string, raw []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".tmp.")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(raw)
	if closed := file.Close(); err == nil {
		err = closed
	}
	if err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

// search reads the machine this program runs on. A file that cannot be read
// is passed over, as it can be another account's.
func (i *indicators) search(ctx context.Context, h *host.Host, root string) (iocHits, error) {
	hits := iocHits{Packages: []string{}, Files: []string{}, Strings: []string{}, Processes: []string{}}
	var names []string
	for _, p := range i.Packages {
		names = append(names, p.Name)
	}
	own := h.Scratch() // it holds the document of the search
	_ = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil && entry.IsDir() && path == own {
			return filepath.SkipDir
		}
		if err != nil || !entry.Type().IsRegular() {
			return nil
		}
		for _, pattern := range i.Files {
			if ok, _ := filepath.Match(pattern, entry.Name()); ok && pattern != "" {
				hits.Files = append(hits.Files, path)
			}
		}
		packages := names
		if !iocLockfile(entry.Name()) {
			packages = nil
		}
		grep(path, packages, i.Strings, &hits)
		return nil
	})
	if len(i.Processes) > 0 {
		out, err := h.Command(ctx, "ps", "aux").Output()
		if err != nil {
			return hits, fmt.Errorf("its processes could not be read: %w", err)
		}
		for line := range lines(out) {
			if slices.ContainsFunc(i.Processes, func(text string) bool { return text != "" && strings.Contains(line, text) }) {
				hits.Processes = append(hits.Processes, line)
			}
		}
	}
	return hits, nil
}

func iocLockfile(name string) bool {
	switch name {
	case "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "uv.lock", "poetry.lock", "Pipfile.lock",
		"composer.lock", "Cargo.lock", "go.sum", "pom.xml", "gradle.lockfile":
		return true
	}
	return false
}

// grep adds the lines of a text file that hold one of the texts.
func grep(path string, packages, texts []string, hits *iocHits) {
	if len(packages)+len(texts) == 0 {
		return
	}
	file, err := os.Open(path)
	if err != nil {
		return
	}
	defer file.Close()
	reader := bufio.NewReaderSize(file, 1<<16)
	if head, _ := reader.Peek(1 << 15); bytes.IndexByte(head, 0) >= 0 {
		return // not a text
	}
	for number := 1; ; number++ {
		line, err := reader.ReadString('\n')
		for _, search := range []struct {
			texts []string
			into  *[]string
		}{{packages, &hits.Packages}, {texts, &hits.Strings}} {
			if slices.ContainsFunc(search.texts, func(text string) bool { return text != "" && strings.Contains(line, text) }) {
				*search.into = append(*search.into, fmt.Sprintf("%s:%d:%s", path, number, strings.TrimRight(line, "\r\n")))
			}
		}
		if err != nil {
			return
		}
	}
}

func (r *run) fetch(url string) ([]byte, error) {
	if _, err := host.Tool("curl"); err != nil {
		return nil, err
	}
	out, stderr, code := output(r.h.Command(r.ctx, "curl", "-fsS", "--connect-timeout", "10", "--max-time", "120", url))
	if code != 0 {
		return nil, errors.New(extract(stderr, 240))
	}
	return out, nil
}

// indicatorsOf makes a search from the packages an OSV advisory names.
func (r *run) indicatorsOf(ident string) ([]byte, error) {
	if strings.Trim(ident, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.:") != "" {
		return nil, fmt.Errorf("not an advisory identifier: %s", ident)
	}
	raw, err := r.fetch("https://api.osv.dev/v1/vulns/" + ident)
	if err != nil {
		return nil, fmt.Errorf("cannot read the advisory %s from OSV: %w", ident, err)
	}
	var advisory struct {
		Affected []struct {
			Package struct{ Name string }
			Ranges  []struct {
				Events []struct {
					Introduced, Fixed string
					Last              string `json:"last_affected"`
				}
			}
		}
	}
	if err := json.Unmarshal(raw, &advisory); err != nil {
		return nil, fmt.Errorf("OSV did not answer with an advisory for %s", ident)
	}
	type affected struct {
		Name     string `json:"name"`
		Versions string `json:"versions_affected"`
	}
	packages := []affected{}
	for _, a := range advisory.Affected {
		var events []string
		for _, r := range a.Ranges {
			for _, e := range r.Events {
				if event := cmp.Or(e.Introduced, e.Fixed, e.Last); event != "" {
					events = append(events, event)
				}
			}
		}
		packages = append(packages, affected{cmp.Or(a.Package.Name, "unknown"), cmp.Or(strings.Join(events, ","), "*")})
	}
	return json.Marshal(map[string]any{
		"id": ident, "packages": packages, "files": []string{}, "strings": []string{}, "processes": []string{}, "dns": []string{},
	})
}

const kevCatalog = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

type kevEntry struct {
	CVE      string   `json:"cveID"`
	Vendor   string   `json:"vendorProject"`
	Product  string   `json:"product"`
	Name     string   `json:"vulnerabilityName"`
	Added    string   `json:"dateAdded"`
	Due      string   `json:"dueDate"`
	Ransom   string   `json:"knownRansomwareCampaignUse"`
	Action   string   `json:"requiredAction"`
	Notes    string   `json:"notes"`
	Weakness []string `json:"cwes"`
}

type kevIndicator struct {
	ID       string   `json:"id"`
	Vendor   string   `json:"vendor_project"`
	Product  string   `json:"product"`
	Name     string   `json:"name"`
	Added    string   `json:"date_added"`
	Due      string   `json:"due_date"`
	Ransom   string   `json:"known_ransomware_campaign_use"`
	Action   string   `json:"required_action"`
	Notes    string   `json:"notes"`
	Weakness []string `json:"cwes"`
}

// updateCatalog fetches CISA's catalog of exploited vulnerabilities, which the
// severity of advisories reads too, and makes a search from its entries added
// since then.
func (r *run) updateCatalog(since string, report bool) ([]byte, error) {
	url := kevCatalog
	if value, ok := seam.Value("kev_url"); ok {
		url = value
	}
	raw, err := r.fetch(url)
	if err != nil {
		return nil, fmt.Errorf("cannot read the CISA KEV feed: %w", err)
	}
	var catalog struct{ Vulnerabilities []kevEntry }
	if json.Unmarshal(raw, &catalog) != nil || catalog.Vulnerabilities == nil {
		return nil, errors.New("CISA KEV feed did not return the expected JSON shape")
	}
	var cutoff int64
	if since != "" {
		if cutoff, err = r.since(since); err != nil {
			return nil, err
		}
	}
	active, ids := []kevIndicator{}, []string{}
	for _, e := range catalog.Vulnerabilities {
		if day, err := time.Parse(time.DateOnly, e.Added); cutoff > 0 && (err != nil || day.Unix() < cutoff) {
			continue
		}
		if e.Weakness == nil {
			e.Weakness = []string{}
		}
		active = append(active, kevIndicator{e.CVE, e.Vendor, e.Product, e.Name, e.Added, e.Due, e.Ransom, e.Action, e.Notes, e.Weakness})
		if e.CVE != "" {
			ids = append(ids, e.CVE)
		}
	}
	slices.SortFunc(active, func(a, b kevIndicator) int { return cmp.Or(cmp.Compare(a.Added, b.Added), cmp.Compare(a.ID, b.ID)) })
	slices.Sort(ids)
	stamp := time.Now()
	doc, err := json.Marshal(map[string]any{
		"id": "cisa-kev", "source": map[string]string{"name": "CISA Known Exploited Vulnerabilities Catalog", "url": url},
		"updated": stamp.Format(isoSeconds), "since": nilIfEmpty(since), "packages": []string{}, "files": []string{}, "strings": slices.Compact(ids),
		"processes": []string{}, "dns": []string{}, "vulnerabilities": active,
	})
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(r.data, "ioc", "catalogs")
	catalogPath, docPath := dir+"/cisa-kev.json", filepath.Join(r.data, "ioc", "cisa-kev-ioc.json")
	// The catalog first: the time of the fetch vouches for it.
	for _, file := range []struct {
		path string
		raw  []byte
	}{{catalogPath, raw}, {dir + "/cisa-kev-fetched", fmt.Appendln(nil, stamp.Unix())}, {docPath, doc}, {r.data + "/last-ioc-update", fmt.Appendln(nil, stamp.Format(isoSeconds))}} {
		if err := replaceFile(file.path, file.raw); err != nil {
			return nil, fmt.Errorf("cannot store the CISA KEV catalog in %s", dir)
		}
	}
	err = writeJSON(dir+"/cisa-kev-update.json", map[string]any{
		"timestamp": stamp.Format(isoSeconds), "source": url, "catalog_path": catalogPath, "ioc_path": docPath,
		"total_vulnerabilities": len(catalog.Vulnerabilities), "active_ioc_vulnerabilities": len(active),
	})
	if err != nil {
		return nil, fmt.Errorf("cannot store the CISA KEV catalog in %s", dir)
	}
	if report {
		_, err = io.WriteString(r.h.Stdout, fmt.Sprintf("Updated IOC catalog: %s\nCISA KEV entries: %d total, %d active for scan\n", docPath, len(catalog.Vulnerabilities), len(active)))
	}
	return doc, err
}

func nilIfEmpty(value string) any {
	if value == "" {
		return nil
	}
	return value
}
