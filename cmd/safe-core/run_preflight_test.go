package main

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runcli"
	"github.com/superbiche/safe/internal/runconfig"
)

type sandboxTerminal struct {
	io.Reader
	bytes.Buffer
}

func (s *sandboxTerminal) Read(p []byte) (int, error) { return s.Reader.Read(p) }

func TestSandboxReview(t *testing.T) {
	for _, tc := range []struct {
		name, status, answer, event string
		code, want                  int
		yes, force, once, remember  bool
	}{
		{"block", "review-urgent", "", "BLOCK", 20, 104, false, false, false, false},
		{"malformed block", "unknown", "", "BLOCK", 20, 104, true, false, false, false},
		{"forced yes", "unknown", "", "BLOCK_FORCED", 20, 0, true, true, true, false},
		{"forced always", "review-urgent", "always\n", "BLOCK_FORCED", 20, 0, false, true, true, false},
		{"forced decline", "review-urgent", "n\n", "BLOCK_FORCED", 20, 1, false, true, false, false},
		{"once", "removable", "yes\n", "GO", 0, 0, false, false, true, false},
		{"remember", "removable", "a\n", "GO", 0, 0, false, false, false, true},
		{"always", "removable", "always\n", "GO", 0, 0, false, false, false, true},
		{"adverse", "keep", "Y\n", "WARN", 10, 0, false, false, true, false},
		{"infra", "unknown", "A\n", "INCONCLUSIVE", 10, 0, false, false, false, true},
		{"missing", "missing", "", "UNAVAILABLE", 127, 0, true, false, false, true},
		{"timeout", "unknown", "y\n", "INCONCLUSIVE", 124, 0, false, false, true, false},
		{"contradictory", "unknown", "\n", "INCONCLUSIVE", 0, 1, false, false, false, false},
		{"truncated", "removable", "a", "GO", 0, 1, false, false, false, false},
		{"long", "removable", "always!\n", "GO", 0, 1, false, false, false, false},
		{"changed policy", "removable", "a\n", "GO", 0, 100, false, false, false, false},
		{"audit failure", "removable", "", "", 0, 1, true, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := roots.Roots{Config: t.TempDir(), Data: t.TempDir()}
			dir := r.Config + "/run"
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			file := dir + "/sandbox-known.json"
			const empty = `{"packages":{"peer":{"n":4}}}`
			if err := os.WriteFile(file, []byte(empty), 0600); err != nil {
				t.Fatal(err)
			}
			if tc.name == "audit failure" {
				if err := os.WriteFile(r.Data+"/run", nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			e := sandboxEntry{sandboxPackage: sandboxPackage{flags: runcli.Sandbox{Kind: "bun"}, label: "bunx", name: "fixture", version: "1.2.3"},
				yes: tc.yes, force: tc.force, timeout: 105 * time.Second}
			input := tc.answer
			if strings.HasSuffix(input, "\n") {
				input += "next\n"
			}
			reader := strings.NewReader(input)
			tty := &sandboxTerminal{Reader: reader}
			var display bytes.Buffer
			calls := 0
			once, rc := e.review(r, tty, &display, func(_ roots.Roots, spec, kind string, timeout time.Duration) (string, int) {
				calls++
				if spec != "fixture@1.2.3" || kind != "bun" || timeout != 105*time.Second || tty.Len() != 0 {
					t.Fatal("probe order or request")
				}
				if tc.name == "changed policy" {
					if err := os.WriteFile(dir+"/blocked.json", []byte(`{"packages":{"fixture":{}}}`), 0600); err != nil {
						t.Fatal(err)
					}
				}
				return tc.status, tc.code
			})
			if calls != 1 || rc != tc.want || once != tc.once {
				t.Fatalf("calls=%d rc=%d once=%t: %s", calls, rc, once, display.String())
			}
			if (tty.Len() != 0) != (!tc.yes && rc != 104) || strings.Contains(display.String(), "[N]o") {
				t.Fatalf("prompt: %q, display: %q", tty.String(), display.String())
			}
			if strings.HasSuffix(input, "\n") && reader.Len() != 5 {
				t.Fatal("read into the next prompt")
			}
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if tc.remember {
				cfg, err := runconfig.Read(file)
				if err != nil || !bytes.Contains(raw, []byte(`"peer"`)) || !bytes.Contains(raw, []byte(`"times_used": 1`)) || cfg["packages"] == nil {
					t.Fatal(string(raw), err)
				}
				if ok, _ := runconfig.SandboxKnown(file, "fixture"); !ok {
					t.Fatal("not remembered")
				}
			} else if string(raw) != empty {
				t.Fatalf("unexpected edit %s", raw)
			}
			if tc.event != "" {
				log, err := os.ReadFile(r.Data + "/run/audit.log")
				if err != nil || !strings.Contains(string(log), "bunx | fixture@1.2.3 | PREFLIGHT | interactive | "+tc.event) || (rc == 1 && !strings.Contains(string(log), "USER_DECLINED")) {
					t.Fatal(string(log), err)
				}
			}
		})
	}
}

func TestSandboxEntryBoundary(t *testing.T) {
	r := roots.Roots{Config: t.TempDir(), Data: t.TempDir()}
	e := sandboxEntry{sandboxPackage: sandboxPackage{flags: runcli.Sandbox{Kind: "npm"}, label: "npx", name: "fixture", version: "1.2.3"}, yes: true, force: true}
	for known, want := range map[bool]int{false: 102, true: 100} {
		e.known = known
		in := strings.NewReader("caller")
		if rc := e.run(r, in, io.Discard, io.Discard); rc != want || in.Len() != 6 {
			t.Fatal(known, rc)
		}
	}
	for _, dir := range []string{r.Config, r.Data} {
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Fatal(entries, err)
		}
	}
}
