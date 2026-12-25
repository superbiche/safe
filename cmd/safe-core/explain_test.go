package main

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/superbiche/safe/docs/contract"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/wrapper"
)

func TestExplain(t *testing.T) {
	run := func(args ...string) (code int, printed string) {
		out, err := os.Create(t.TempDir() + "/out")
		if err != nil {
			t.Fatal(err)
		}
		defer out.Close()
		code = explainCommand(&host.Host{Stdout: out, Stderr: out}, args)
		raw, err := os.ReadFile(out.Name())
		if err != nil {
			t.Fatal(err)
		}
		return code, string(raw)
	}
	if code, printed := run("--json"); code != 0 || printed != contract.JSON() || !json.Valid([]byte(printed)) {
		t.Errorf("--json: %d, not the contract", code)
	}
	code, printed := run()
	for _, part := range []string{"WHAT IS GATED\n", "  100  ", "  102  ", "  104  ", "\nOPERATOR ALLOW FLOWS\n"} {
		if code != 0 || !strings.Contains(printed, part) {
			t.Errorf("%d, missing %q", code, part)
		}
	}
	if code, printed := run("other"); code != 2 || printed != "usage: safe explain [--json]\n" {
		t.Errorf("an unknown option: %d %q", code, printed)
	}
}

// An agent trusts a gate the contract names, and branches on the codes it
// lists.
func TestTheContractNamesWhatIsGated(t *testing.T) {
	var d explanation
	if err := json.Unmarshal([]byte(contract.JSON()), &d); err != nil {
		t.Fatal(err)
	}
	var surfaces []string
	for _, gated := range d.Gated {
		surfaces = append(surfaces, strings.FieldsFunc(gated.Surface, func(r rune) bool { return r == ',' || r == ' ' })...)
	}
	for _, tool := range wrapper.Tools {
		if !slices.Contains(surfaces, tool) {
			t.Errorf("%s has a wrapper and is not in the contract", tool)
		}
	}
	// A wrapper without a gate refuses everything, and a gate without a wrapper
	// is never asked.
	gated := newGate(nil).Names()
	slices.Sort(gated)
	if want := slices.Sorted(slices.Values(wrapper.Tools)); !slices.Equal(gated, want) {
		t.Errorf("the gate knows %q, the wrappers are %q", gated, want)
	}
	text := d.text()
	for _, code := range []int{host.Policy, host.Operator, host.Blocked} {
		if !strings.Contains(text, fmt.Sprintf("\n  %d  ", code)) {
			t.Errorf("the contract does not say what %d is", code)
		}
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
