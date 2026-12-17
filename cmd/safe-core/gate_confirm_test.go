package main

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

type brokenGateOutput struct{}

func (brokenGateOutput) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestGateConfirm(t *testing.T) {
	for _, kind := range []string{"socket", "pending", "tolerated", "rate-limit"} {
		var out, prompt bytes.Buffer
		if rc := run([]string{"gate-confirm", kind}, strings.NewReader("yes\n"), &out, &prompt); rc != 102 || out.Len()+prompt.Len() != 0 {
			t.Fatalf("%s read from nonterminal, rc=%d", kind, rc)
		}
		pkg := "@example/tool@1.2.3"
		if kind == "rate-limit" {
			pkg = ""
		}
		for _, line := range []string{"y", "Y", "yes", "YES", "n", "N", "no", "NO", "", "Yes", "NO ", " n", "n\r"} {
			out.Reset()
			prompt.Reset()
			rc := askGate(kind, pkg, strings.NewReader(line+"\n"), &prompt, &out)
			want := "no"
			if kind == "socket" {
				switch line {
				case "n", "N", "no", "NO":
				default:
					want = "yes"
				}
			} else if line == "y" || line == "Y" || line == "yes" || line == "YES" {
				want = "yes"
			}
			if rc != 0 || out.String() != "gate-confirm/1\x00"+kind+"\x00"+pkg+"\x00"+want+"\x00end\x00" {
				t.Fatalf("%s %q: rc=%d reply=%q", kind, line, rc, out.String())
			}
			hint := map[string]string{"socket": "[Y/n]", "pending": "still pending", "rate-limit": "command only", "tolerated": "host-allow/tolerate"}
			if !strings.Contains(prompt.String(), hint[kind]) || !strings.Contains(prompt.String(), pkg) {
				t.Fatal(prompt.String())
			}
		}
	}
}

func TestGateNoAnswer(t *testing.T) {
	input := strings.NewReader("yes please\nn\n")
	if line, ok := gateReply(input); !ok || line == "yes" {
		t.Fatal("long answer treated as yes or failed")
	}
	if line, ok := gateReply(input); !ok || line != "n" {
		t.Fatal("second answer lost")
	}
	for _, input := range []string{"", "n", "yes", "n\x00\n"} {
		var out bytes.Buffer
		if rc := askGate("socket", "x", strings.NewReader(input), io.Discard, &out); rc != 102 || out.Len() != 0 {
			t.Fatalf("input %q: %d %q", input, rc, out.String())
		}
	}
	if askGate("unknown", "x", nil, nil, nil) != 2 ||
		askGate("rate-limit", "x", nil, nil, nil) != 2 ||
		askGate("socket", "x", nil, brokenGateOutput{}, nil) != 102 ||
		askGate("socket", "x", strings.NewReader("n\n"), io.Discard, brokenGateOutput{}) != 3 {
		t.Fatal("broken request, terminal or reply")
	}
}
