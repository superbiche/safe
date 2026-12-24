package laneredact

import "testing"

func TestTextIsOnePrintableLine(t *testing.T) {
	for in, want := range map[string]string{
		"plain@1.0.0":                        "plain@1.0.0",
		"a\tb\nc":                            "a b c",
		"\x1b[2Jevil\x7f\x00":                "[2Jevil",
		"x\u200by\u202ez\u2066\ufeff\u061c!": "xyz!",
		"c1\u009bend":                        "c1end",
		"caf\u00e9 \u2192":                   "caf\u00e9 \u2192",
		"bad\xffbyte":                        "bad\xffbyte",
	} {
		if got := Controls(in); got != want {
			t.Errorf("Controls(%q) = %q, want %q", in, got, want)
		}
	}
	if got := Text("https://user:secretvalue@host/\x07x"); got == "https://user:secretvalue@host/x" {
		t.Errorf("Text kept a credential: %q", got)
	}
}
