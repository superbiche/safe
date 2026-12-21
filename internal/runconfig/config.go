// Package runconfig owns runner startup and the settings used at run time.
// Other sections of the same operator-owned file remain opaque.
package runconfig

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/gpgstatus"
	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/strictjson"
)

//go:embed default.json
var defaults string

type initialFile struct{ path, contents string }

// Keep the creation order and the final readiness check on the same list.
func initialFiles(config, data string) []initialFile {
	const empty = "{\"packages\":{}}\n"
	return []initialFile{
		{config + "/host-allow.json", empty},
		{config + "/scripts-allow.json", empty},
		{config + "/sandbox-known.json", empty},
		{config + "/install-known.json", empty},
		{config + "/blocked.json", empty},
		{config + "/config.json", defaults},
		{data + "/audit.log", ""},
	}
}

// Init creates only missing state, never replacing a concurrent writer.
func Init(config, data string) error {
	if !filepath.IsAbs(config) || !filepath.IsAbs(data) {
		return os.ErrInvalid
	}
	for _, dir := range []string{config, data} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
	}
	for _, file := range initialFiles(config, data) {
		if err := jsonfile.Seed(file.path, file.contents); err != nil {
			return err
		}
	}
	return Verify(config, data)
}

// Verify follows operator links like Seed. Stat never opens a FIFO and
// this pass must not recreate anything removed during initialization.
func Verify(config, data string) error {
	if !filepath.IsAbs(config) || !filepath.IsAbs(data) {
		return os.ErrInvalid
	}
	for _, file := range initialFiles(config, data) {
		info, err := os.Stat(file.path)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return os.ErrInvalid
		}
	}
	return nil
}

type Config map[string]any

// Read follows operator symlinks to regular files. Never wait on a FIFO.
// A missing config under --no-init uses defaults without seeding anything.
func Read(path string) (Config, error) {
	if !filepath.IsAbs(path) {
		return nil, os.ErrInvalid
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		if _, e := os.Lstat(path); errors.Is(e, os.ErrNotExist) {
			return Config{}, nil
		}
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	return parseConfig(raw)
}

func parseConfig(raw []byte) (Config, error) {
	if !utf8.Valid(raw) || strictjson.ExactDocument(raw) != nil {
		return nil, os.ErrInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var c Config
	if dec.Decode(&c) != nil || c == nil {
		return nil, os.ErrInvalid
	}
	return c, nil
}

// FollowSigners reads only the exact follow.signers path from the same
// snapshot the runner checks. One invalid member invalidates the whole list.
func FollowSigners(raw []byte) ([]string, error) {
	c, err := parseConfig(raw)
	if err != nil {
		return nil, err
	}
	return c.FollowSigners()
}

// FollowSigners validates the signer list from this configuration snapshot.
func (c Config) FollowSigners() ([]string, error) {
	signers, err := c.signerList()
	if err != nil {
		return nil, err
	}
	slices.Sort(signers)
	return slices.Compact(signers), nil
}

// Keep the original order and repetitions until the operation is known.
func (c Config) signerList() ([]string, error) {
	follow, ok := c["follow"].(map[string]any)
	if !ok && c["follow"] != nil {
		return nil, os.ErrInvalid
	}
	values, ok := follow["signers"].([]any)
	if !ok && follow["signers"] != nil {
		return nil, os.ErrInvalid
	}
	signers := make([]string, 0, len(values))
	for _, v := range values {
		s, ok := v.(string)
		if !ok || !gpgstatus.ValidFingerprint(s) {
			return nil, os.ErrInvalid
		}
		signers = append(signers, strings.ToUpper(s))
	}
	return signers, nil
}

// Match jq -r and Bash command substitution, including trailing line feeds.
// A NUL must never turn one field into two in the shell protocol.
func scalar(v any) (string, error) {
	var s string
	switch x := v.(type) {
	case string:
		s = x
	case nil:
		return "", nil
	default:
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(x); err != nil {
			return "", err
		}
		s = b.String()
	}
	if strings.IndexByte(s, 0) >= 0 {
		return "", os.ErrInvalid
	}
	return strings.TrimRight(s, "\n"), nil
}

// Setting selects a single value at its point of use. In particular a
// status check never needs the signing selector.
func (c Config) Setting(key string) (string, error) {
	switch key {
	case "warn-env":
		// The legacy filter is .warn_env_files // true. jq also defaults false.
		v := c["warn_env_files"]
		if v == nil || v == false {
			return "true", nil
		}
		s, err := scalar(v)
		if err != nil {
			return "", err
		}
		if s == "true" {
			return "true", nil
		}
		return "false", nil
	case "auto-export", "signing-key":
		follow, ok := c["follow"].(map[string]any)
		if !ok && c["follow"] != nil {
			return "", os.ErrInvalid
		}
		if key == "auto-export" {
			if follow["auto_export"] == false {
				return "false", nil
			}
			return "true", nil
		}
		return optionalString(follow["signing_key"], true)
	case "npx", "bunx", "uvx", "pipx":
		runners, ok := c["runners"].(map[string]any)
		if !ok && c["runners"] != nil {
			return "", os.ErrInvalid
		}
		return optionalString(runners[key+"_real"], false)
	}
	return "", os.ErrInvalid
}

func optionalString(v any, nullText bool) (string, error) {
	if v == nil || v == false {
		return "", nil
	}
	if _, ok := v.(string); !ok {
		return "", os.ErrInvalid
	}
	s, err := scalar(v)
	if nullText && s == "null" {
		s = ""
	}
	return s, err
}
