// Package releasestate handles the local install record and last pass of
// release follow. Neither file grants signer trust.
package releasestate

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/superbiche/safe/internal/strictjson"
)

const schema = "safe-release-follow/1"

func object(raw string) (map[string]json.RawMessage, error) {
	if !utf8.ValidString(raw) {
		return nil, os.ErrInvalid
	}
	return strictjson.ParseObject([]byte(raw))
}

func text(raw json.RawMessage) (string, bool) {
	var s string
	ok := len(raw) > 0 && raw[0] == '"' && json.Unmarshal(raw, &s) == nil
	return s, ok
}

var extras = [...]string{"--review-timer", "--tools-scan-timer", "--with-completions", "--agent-skills"}

// Record checks flags without normalizing their order or repetitions.
// With --checkout the shell supplies its own physical checkout directory.
func Record(raw string, override bool) (string, []string, error) {
	doc, err := object(raw)
	if err != nil {
		return "", nil, err
	}
	if v, present := doc["schema"]; present {
		if s, _ := text(v); s != schema {
			return "", nil, os.ErrInvalid
		}
	}
	var checkout string
	if !override {
		checkout, _ = text(doc["checkout"])
		if !strings.HasPrefix(checkout, "/") || strings.ContainsAny(checkout, "\x00\r\n") {
			return "", nil, os.ErrInvalid
		}
	}
	var flags []string
	if json.Unmarshal(doc["install_flags"], &flags) != nil || len(flags) == 0 {
		return "", nil, os.ErrInvalid
	}
	for _, f := range flags {
		switch f {
		case "--all", "--run", "--audit", "--wrappers", "--no-wrappers":
		default:
			if !slices.Contains(extras[:], f) {
				return "", nil, os.ErrInvalid
			}
		}
	}
	return checkout, flags, nil
}

// Union merges successful installer selections. --no-wrappers adds run
// and audit without removing wrappers selected on an earlier invocation.
func Union(current, existing []string) []string {
	seen := make(map[string]bool)
	for _, list := range [][]string{current, existing} {
		for _, f := range list {
			switch f {
			case "--all":
				seen["--wrappers"] = true
				fallthrough
			case "--no-wrappers":
				seen["--run"], seen["--audit"] = true, true
			default:
				seen[f] = true
			}
		}
	}
	out := []string{}
	switch {
	case seen["--run"] && seen["--audit"] && seen["--wrappers"]:
		out = append(out, "--all")
	case seen["--run"] && seen["--audit"]:
		out = append(out, "--no-wrappers")
	default:
		for _, f := range []string{"--run", "--audit", "--wrappers"} {
			if seen[f] {
				out = append(out, f)
			}
		}
	}
	for _, f := range extras {
		if seen[f] {
			out = append(out, f)
		}
	}
	return out
}
