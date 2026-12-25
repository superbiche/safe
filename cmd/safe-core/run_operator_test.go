package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// Without the operator's terminal each trust escalation names the exact
// command to hand over, reads nothing and changes nothing.
func TestOperatorRefusal(t *testing.T) {
	home := t.TempDir()
	useRoots(t, home)
	fp := strings.Repeat("a", 40)
	for _, tc := range []struct{ words, command, suffix string }{
		{"host-allow add @org/pkg@1.2.3 --bad private-marker", "host-allow add", " @org/pkg@1.2.3"},
		{"host-allow update pkg@2.0.0", "host-allow update", " pkg@2.0.0"},
		{"scripts-allow add example@1.0.0", "scripts-allow add", " example@1.0.0"},
		{"host-allow follow-signer add " + fp, "host-allow follow-signer add", " " + strings.ToUpper(fp)},
		{"host-allow follow-signer remove " + fp, "host-allow follow-signer remove", " " + strings.ToUpper(fp)},
		{"host-allow export --sign --out private-marker", "host-allow export --sign", ""},
		{"private-registry export --sign", "private-registry export --sign", ""},
		{"private-registry add corp --origin private-marker", "private-registry add corp ...", ""},
		{"private-registry remove end", "private-registry remove end", ""},
		{"private-registry forget-origin peer", "private-registry forget-origin peer", ""},
	} {
		var out, diag bytes.Buffer
		in := strings.NewReader("caller")
		rc := startRunner("safe-run", nil, append([]string{"--no-init"}, strings.Fields(tc.words)...), in, &out, &diag)
		want := runError + "BLOCKED: " + tc.command + " requires an interactive operator terminal\n" +
			runError + "  ask the operator to run: safe run " + tc.command + tc.suffix + "\n" +
			runError + "  agent contract: safe explain\n"
		if rc != 102 || diag.String() != want || out.Len() != 0 || in.Len() != 6 {
			t.Errorf("%s: %d %q %q", tc.words, rc, out.String(), diag.String())
		}
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatal(entries, err)
	}
}

func TestAnAnswerIsOneWholeLine(t *testing.T) {
	input := strings.NewReader("yes please\nn\n")
	if line, ok := gateReply(input); !ok || line == "yes" {
		t.Fatal("a long answer was taken for yes, or lost")
	}
	if line, ok := gateReply(input); !ok || line != "n" {
		t.Fatal("the answer to the next question was read with the first")
	}
	for _, cut := range []string{"", "n", "yes", "n\x00\n"} {
		if line, ok := gateReply(strings.NewReader(cut)); ok {
			t.Errorf("%q answers %q", cut, line)
		}
	}
}

func TestRegistryEcosystems(t *testing.T) {
	for word, want := range map[string]string{"bun": "npm", "golang": "go", "uv": "python", "composer": "composer", "php": "composer", "cargo": ""} {
		reg, err := registryOptions([]string{"--ecosystem", word, "--origin", "https://packages.example.com", "--namespace", "acme/*"})
		if (err == nil) != (want != "") || err == nil && reg.Ecosystem != want {
			t.Errorf("%s: %q %v", word, reg.Ecosystem, err)
		}
	}
}
