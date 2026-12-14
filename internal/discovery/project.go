package discovery

import (
	"bufio"
	"errors"
	"io"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
)

// These are the per-root markers, not the walk's manifest list. In
// particular, requirements.lock selects Python on an established root,
// while requirements-extra.txt alone only establishes the root.
var ecosystems = [...]struct {
	name, scanner string
	markers       []string
}{
	{"npm", "npm-audit", []string{"package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"}},
	{"python", "pip-audit", []string{"pyproject.toml", "requirements.txt", "requirements-dev.txt", "requirements.lock", "uv.lock", "poetry.lock", "Pipfile.lock"}},
	{"php", "composer-audit", []string{"composer.json", "composer.lock"}},
	{"rust", "cargo-audit", []string{"Cargo.toml", "Cargo.lock"}},
	{"go", "govulncheck", []string{"go.mod", "go.sum"}},
}

// EcosystemMarkers includes every file whose presence can change the
// selection on an established root, even if discovery would not list it.
func EcosystemMarkers() []string {
	var markers []string
	for _, eco := range ecosystems {
		markers = append(markers, eco.markers...)
	}
	return markers
}

type settings [len(ecosystems)]struct {
	enabled string // empty means automatic
	scanner string
}

var scannerName = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

const configSpace = " \t\r\n\v\f"

func (cfg *settings) assign(section, line string) {
	key, value, ok := strings.Cut(line, ":")
	if !ok {
		return
	}
	value = strings.TrimLeft(value, configSpace)
	for i, eco := range ecosystems {
		if key != eco.name {
			continue
		}
		switch section {
		case "ecosystems:":
			if value == "true" || value == "false" {
				cfg[i].enabled = value
			}
		case "scanners:":
			if scannerName.MatchString(value) {
				cfg[i].scanner = value
			}
		}
		return
	}
}

// .safe-audit is line-oriented. Only recognized headers change the
// section. Invalid assignments leave the last valid value in force.
func parseConfig(r io.Reader, ignore func(string) error) (settings, error) {
	var cfg settings
	section := ""
	reader := bufio.NewReader(r)
	for {
		line, err := reader.ReadString('\n')
		if err != nil && err != io.EOF {
			return settings{}, err
		}
		line, _, _ = strings.Cut(line, "#")
		line = strings.Trim(strings.ReplaceAll(line, "\x00", ""), configSpace)
		switch {
		case line == "ignore:" || line == "ecosystems:" || line == "scanners:":
			section = line
		case section == "ignore:":
			if ignore != nil && strings.HasPrefix(line, "-") {
				if p := strings.TrimLeft(line[1:], configSpace); p != "" {
					if e := ignore(p); e != nil {
						return settings{}, e
					}
				}
			}
		default:
			cfg.assign(section, line)
		}
		if err == io.EOF {
			return cfg, nil
		}
	}
}

func loadSettings(path string, ignore func(string) error) (*settings, error) {
	f, err := regular(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrInvalid) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	cfg, err := parseConfig(f, ignore)
	return &cfg, err
}

// Selection names an adapter. The dispatcher handles unknown names as
// configuration errors and never runs a program named by the project.
type Selection struct{ Ecosystem, Scanner string }

// SelectProject reads only the root's own configuration. Re-evaluate it at
// both the requirements check and collection, just as for the marker files.
func SelectProject(root string, explicitPip bool) ([]Selection, error) {
	if !filepath.IsAbs(root) {
		return nil, fs.ErrInvalid
	}
	cfg, err := loadSettings(filepath.Join(root, ".safe-audit"), nil)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		cfg = &settings{}
	}
	var selected []Selection
	for i, eco := range ecosystems {
		switch cfg[i].enabled {
		case "false":
			continue
		case "":
			if !(eco.name == "python" && explicitPip) && !hasMarker(root, eco.markers) {
				continue
			}
		}
		scanner := cfg[i].scanner
		if scanner == "" {
			scanner = eco.scanner
		}
		selected = append(selected, Selection{eco.name, scanner})
	}
	return selected, nil
}

func hasMarker(root string, markers []string) bool {
	for _, name := range markers {
		if regularFile(filepath.Join(root, name)) {
			return true
		}
	}
	return false
}
