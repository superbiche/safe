package auditmachine

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/strictjson"
)

type Cache map[string]json.RawMessage
type Entry map[string]*string

var probeTools = []string{"osv-scanner", "grype", "syft", "govulncheck", "cargo-audit", "pip-audit", "socket"}

// ParseProbe consumes the existing local/remote command's tab-separated
// records. Ignore login banners but never turn a truncated reply into misses.
func ParseProbe(data []byte) (Entry, error) {
	entry := make(Entry)
	for _, line := range strings.Split(string(data), "\n") {
		name, path, ok := strings.Cut(line, "\t")
		if !ok {
			continue
		}
		for _, tool := range probeTools {
			if name != tool {
				continue
			}
			if _, exists := entry[name]; exists || !utf8.ValidString(path) || strings.ContainsRune(path, 0) {
				return nil, os.ErrInvalid
			}
			if path == "" {
				entry[name] = nil
			} else {
				entry[name] = &path
			}
			break
		}
	}
	if len(entry) != len(probeTools) {
		return nil, os.ErrInvalid
	}
	return entry, nil
}

func parseEntry(raw json.RawMessage) (Entry, error) {
	var e Entry
	if !utf8.Valid(raw) || strictjson.ExactDocument(raw) != nil || json.Unmarshal(raw, &e) != nil || e == nil {
		return nil, os.ErrInvalid
	}
	for k, v := range e {
		if strings.ContainsRune(k, 0) || v != nil && strings.ContainsRune(*v, 0) {
			return nil, os.ErrInvalid
		}
	}
	return e, nil
}

var errMalformed = errors.New("malformed tools cache")

func ReadCache(file string) (Cache, error) {
	raw, err := readRegular(file, syscall.O_NOFOLLOW)
	if err != nil {
		return nil, err
	}
	c, err := strictjson.ParseObject(raw)
	if err != nil || !utf8.Valid(raw) {
		return nil, errMalformed
	}
	return c, nil
}

func (c Cache) Has(name string) bool {
	raw := c[name]
	return len(raw) != 0 && !bytes.Equal(raw, []byte("null")) && !bytes.Equal(raw, []byte("false"))
}

func (c Cache) Get(name string) (Entry, error) {
	if !c.Has(name) {
		return nil, nil
	}
	return parseEntry(c[name])
}

func (c Cache) Names() []string {
	seen := map[string]bool{}
	for name := range c {
		e, _ := c.Get(name)
		for k, v := range e {
			if v != nil {
				seen[k] = true
			}
		}
	}
	names := make([]string, 0, len(seen))
	for k := range seen {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

func (e Entry) Path(tool string) string {
	if v := e[tool]; v != nil {
		return *v
	}
	return ""
}

func (e Entry) Missing(tools []string) []string {
	var missing []string
	for _, tool := range tools {
		if e.Path(tool) == "" {
			missing = append(missing, tool)
		}
	}
	return missing
}

// Only the re-derivable cache is repaired. Filesystem failures must
// remain distinguishable from a working cache with no matching tool.
func repairable(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, errMalformed)
}

func Ensure(file string) error {
	if _, err := ReadCache(file); !repairable(err) {
		return err
	}
	return jsonfile.WithLock(file, func() error {
		if _, err := ReadCache(file); !repairable(err) {
			return err
		}
		return jsonfile.WriteAtomic(file, Cache{})
	})
}

// Update re-reads all entries under a stable lock. Locking the cache inode
// itself would leave a second writer holding the old file after rename.
func Update(file, machine string, raw []byte, local bool) (bool, error) {
	next, err := parseEntry(raw)
	if err != nil {
		return false, err
	}
	changed := false
	err = jsonfile.WithLock(file, func() error {
		c, err := ReadCache(file)
		if repairable(err) {
			c = Cache{}
		} else if err != nil {
			return err
		}
		old, _ := c.Get(machine)
		if local {
			for tool, v := range next {
				if v != nil {
					continue
				}
				p := old.Path(tool)
				if filepath.IsAbs(p) && executable(p) {
					next[tool] = old[tool]
				}
			}
		}
		if reflect.DeepEqual(next, old) {
			return nil
		}
		c[machine], err = json.Marshal(next)
		if err != nil {
			return err
		}
		if err = jsonfile.WriteAtomic(file, c); err != nil {
			return err
		}
		changed = true
		return nil
	})
	return changed, err
}

func executable(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && syscall.Access(path, 1) == nil
}
