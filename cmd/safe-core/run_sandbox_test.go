package main

import (
	"strings"
	"testing"
)

func TestRunDispatchSandbox(t *testing.T) {
	for _, c := range []struct {
		mode, kind, input, reply string
		rc                       int
	}{
		{"--install", "npm", "A@1\000-w\000@S/P@2\000--strict\000-s\000end\000", "--install\000npm\0000\0001\0000\0000\0001\0000\000explicit\000a\000explicit\000@s/p\000end\000", 0},
		{"--package", "uv", "Py@v@\xff\n\000end\000", "--package\000uv\000explicit\000Py\000end\000", 0},
		{"--package", "npm", "end\000end\000", "--package\000npm\000bare\000end\000end\000", 0},
		{"--package", "npm", "end\000", "", 3},
		{"--install", "npm", "x\000end", "", 3},
		{"--install", "uv", "end\000", "", 2},
		{"--package", "unknown", "end\000", "", 2},
		{"--sandbox", "npm", "end\000", "", 3},
		{"--sandbox", "npm", strings.Repeat("0\000", 12) + "extra\000end\000", "", 3},
		{"--sandbox", "npm", strings.Repeat("2\000", 12) + "end\000", "", 3},
	} {
		var out strings.Builder
		rc := runDispatch([]string{c.mode, c.kind}, strings.NewReader(c.input), &out)
		if rc != c.rc || out.String() != c.reply {
			t.Errorf("%+v: %d %q", c, rc, out.String())
		}
	}
}
