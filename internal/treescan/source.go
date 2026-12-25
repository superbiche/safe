package treescan

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
)

type sourceFinding struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Summary  string `json:"summary"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Text     string `json:"text"`
}

const credentialNames = `(GITHUB_TOKEN|NPM_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|AWS_SECRET_ACCESS_KEY|AWS_ACCESS_KEY_ID|SSH_AUTH_SOCK)`

var sourceRules = []struct {
	rule, summary string
	pattern       *regexp.Regexp
}{
	{"remote_download_to_shell", "remote download piped or chained to an interpreter",
		regexp.MustCompile(`(curl|wget)[^|;]*(https?|ftp)://[^|;]*(\||;\s*)\s*(sudo\s+)?(sh|bash|zsh|python|node|perl|ruby)`)},
	{"remote_shell_exec", "shell execution fetches a remote payload",
		regexp.MustCompile(`(sh|bash|zsh)\s+-c[^#]*(curl|wget)[^#]*(https?|ftp)://`)},
	{"node_remote_exec", "Node child_process call references a remote payload",
		regexp.MustCompile(`child_process\.(exec|execSync|spawn|spawnSync)[^#]*(curl|wget|https?://)`)},
	{"dynamic_eval_loader", "dynamic evaluation references loader primitives",
		regexp.MustCompile(`(eval|new\s+Function)\s*\([^#]*(fetch|axios|atob|Buffer\.from)`)},
	{"credential_network_use", "credential-like environment variable appears near network code",
		regexp.MustCompile(credentialNames + `[^#]*(fetch|axios|curl|wget|https?://)|(fetch|axios|curl|wget|https?://)[^#]*` + credentialNames)},
}

func noSourceScan(note string) json.RawMessage {
	return json.RawMessage(`{"status":"skipped","note":"` + note + `","scanned_files":0,"total":0,"findings":[]}`)
}

// sourceScan reads the files line by line for shapes that fetch and run code.
// A nil list means every file under source but skip and what is below it,
// else they are files of base.
func sourceScan(base, source string, files, skip []string) (json.RawMessage, error) {
	if files == nil {
		base = source
		_ = filepath.WalkDir(source, func(path string, entry fs.DirEntry, err error) error {
			if slices.Contains(skip, path) {
				if entry != nil && entry.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if err == nil && entry.Type().IsRegular() {
				files = append(files, path)
			}
			return nil // what cannot be read is not in the count
		})
	}
	findings := []sourceFinding{}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil || bytes.IndexByte(raw, 0) >= 0 {
			continue
		}
		name, err := filepath.Rel(base, file)
		if err != nil {
			return nil, err
		}
		for i, line := range bytes.Split(raw, []byte("\n")) {
			for _, rule := range sourceRules {
				if rule.pattern.Match(line) {
					findings = append(findings, sourceFinding{rule.rule, "WARN", rule.summary, name, i + 1, extract(line, 180)})
				}
			}
		}
	}
	key := func(f sourceFinding) string { return fmt.Sprintf("%s:%s:%d", f.Rule, f.File, f.Line) }
	slices.SortFunc(findings, func(a, b sourceFinding) int { return cmp.Compare(key(a), key(b)) })
	return json.Marshal(struct {
		Status   string          `json:"status"`
		Note     *string         `json:"note"`
		Scanned  int             `json:"scanned_files"`
		Total    int             `json:"total"`
		Findings []sourceFinding `json:"findings"`
	}{"ok", nil, len(files), len(findings), findings})
}
