package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/superbiche/safe/docs/contract"
)

func TestExplain(t *testing.T) {
	source := contract.JSON()
	for _, mode := range []string{"json", "text"} {
		var args []string
		if mode == "json" {
			args = []string{"--json"}
		}
		in := strings.NewReader("caller")
		var body, reply bytes.Buffer
		if rc := run(append([]string{"explain"}, args...), in, &body, &reply); rc != 0 || in.Len() != 6 || reply.Len() != 0 {
			t.Fatalf("%s: rc=%d, stderr=%q", mode, rc, reply.String())
		}
		if mode == "json" {
			if body.String() != source || !json.Valid(body.Bytes()) {
				t.Fatal("not the embedded contract")
			}
		} else {
			for _, part := range []string{"WHAT IS GATED\n", "  100  ", "  102  ", "  104  ", "\nOPERATOR ALLOW FLOWS\n"} {
				if !strings.Contains(body.String(), part) {
					t.Errorf("missing %q", part)
				}
			}
		}
		bound := append([]string{"--match"}, args...)
		if rc := explain(bound, strings.NewReader(source), &reply); rc != 0 || reply.String() != "explain/1\x00"+mode+"\x00"+body.String()+"\x00end\x00" {
			t.Errorf("%s: rc=%d, incorrect reply", mode, rc)
		}
		for _, wrong := range []string{"", source[:len(source)-1], source + " ", source + "\x00"} {
			reply.Reset()
			if rc := explain(bound, strings.NewReader(wrong), &reply); rc != 1 || reply.Len() != 0 {
				t.Fatalf("%s mismatch: rc=%d, reply length=%d", mode, rc, reply.Len())
			}
		}
	}
	var out bytes.Buffer
	if rc := explain([]string{"other"}, nil, &out); rc != 2 || out.Len() != 0 {
		t.Fatal("accepted invalid option")
	}
}

func TestExplainWrapping(t *testing.T) {
	for s, want := range map[string]string{
		"éé a bb": "  éé a\n  bb",
		"a b c":   "  a b c",
		"a  b":    "  a  b",
		"12345":   "  \n  12345",
	} {
		if got := wrapExplanation(s, 6, "  "); got != want {
			t.Errorf("%q => %q, want %q", s, got, want)
		}
	}
}

func TestExplainOptionalSections(t *testing.T) {
	var d explanation
	if err := json.Unmarshal([]byte(`{"refusal_note":"","preflight":"","environment":""}`), &d); err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"HOW A REFUSAL LOOKS\n  \n  \n\nPREFLIGHT\n  \n\nEXIT CODES", "WHAT SAFE HOLDS AGAINST YOUR ENVIRONMENT\n  \n\nWHAT AN AGENT SHOULD DO"} {
		if !strings.Contains(d.text(), part) {
			t.Errorf("missing empty section %q", part)
		}
	}
	absent := (&explanation{}).text()
	if !strings.Contains(absent, "HOW A REFUSAL LOOKS\n  \n\nEXIT CODES") || strings.Contains(absent, "WHAT SAFE HOLDS AGAINST YOUR ENVIRONMENT") {
		t.Fatal("unexpected optional sections")
	}
}
