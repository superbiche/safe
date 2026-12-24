package tomlread

import (
	"encoding/json"
	"math"
	"os/exec"
	"reflect"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	got, err := Parse([]byte(`# a comment
title = "a\tb \u00e9 \"q\""
path = 'C:\x' # another
"quoted key" = 1_000
site."pypi.org".ok = true
hex = 0xff
less = -3
f = 6.5e-1
on = 2026-12-21T00:00:00Z
at = 2026-12-21 07:32:00
day = 2026-12-21
long = """
one \
   two "" three"""""
raw = '''
\n'''
list = [
  "a", # why
  { name = "b", x.y = 2 },
  [],
]
[tool.uv]
package = false
[tool.uv.sources]
b = { path = "../b", editable = true }
[tool]
late = 1
[[package]]
name = "one"
[package.metadata]
k = "v"
[[package]]
name = "two"
`))
	if err != nil {
		t.Fatal(err)
	}
	want := Table{
		"title": "a\tb é \"q\"", "path": `C:\x`, "quoted key": int64(1000), "site": Table{"pypi.org": Table{"ok": true}},
		"hex": int64(255), "less": int64(-3), "f": 0.65, "on": Date("2026-12-21T00:00:00Z"), "at": Date("2026-12-21 07:32:00"), "day": Date("2026-12-21"),
		"long": `one two "" three""`, "raw": `\n`,
		"list":    []any{"a", Table{"name": "b", "x": Table{"y": int64(2)}}, []any{}},
		"tool":    Table{"uv": Table{"package": false, "sources": Table{"b": Table{"path": "../b", "editable": true}}}, "late": int64(1)},
		"package": []any{Table{"name": "one", "metadata": Table{"k": "v"}}, Table{"name": "two"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("read\n%#v\nnot\n%#v", got, want)
	}
	if got.Table("tool", "uv", "sources", "b").Text("path") != "../b" || got.Table("tool", "none") != nil {
		t.Error("a path of keys is not followed")
	}
	if list, whole := got.Tables("package"); len(list) != 2 || !whole {
		t.Error("the array of tables is not a list")
	}
	if _, whole := got.Strings("list"); whole {
		t.Error("a mixed list passes for one of strings")
	}
}

// What is wrong is an error, never half a document.
var broken = []string{
	"a = 1\na = 2", "a = 1\n[a]", "[a]\n[a]", "[a]\nb = 1\n[a.b]", "a = {b = 1}\n[a]", "a = {b = 1}\n[a.c]", "a = {b = 1}\na.c = 2",
	"[a.b]\n[a]\nb.c = 1", "a.b = 1\n[a]", "[[a]]\n[a]", "[a]\n[[a]]", "a = [1]\n[[a]]", "a = 1 b = 2", "a = \"x\ny\"", "a = 'x", "a = \"\\q\"",
	"a = \"\\ud800\"", "a = 01", "a = 1__0", "a = 1.", "a = .5", "a = +0x1", "a = tru", "a =", "= 1", "a", "[a", "[]", "[[a]", "a = [1", "a = [1 2]",
	"a = {b = 1", "a = {b = 1,}", "a = {\nb = 1}", "a = 99999999999999999999", "a = 2026-13-01", "a = 07:32:00Z", "a.b.\n", "a = \"\x01\"", "# \x01", "a = 1\r",
	"a = \xff", "a = " + strings.Repeat("[", 200) + strings.Repeat("]", 200),
}

func TestParseRefuses(t *testing.T) {
	for _, text := range broken {
		if got, err := Parse([]byte(text)); err == nil {
			t.Errorf("%q reads as %v", text, got)
		}
	}
}

// Python's own reader agrees on what is TOML and on what it says.
func TestAgreesWithPython(t *testing.T) {
	python, err := exec.LookPath("/usr/bin/python3")
	if err != nil {
		t.Skip("no Python")
	}
	const reader = `
import json, sys, tomllib
def plain(v):
    if isinstance(v, dict): return {k: plain(x) for k, x in v.items()}
    if isinstance(v, list): return [plain(x) for x in v]
    return v if isinstance(v, (str, int, float, bool)) else "date"
out = []
for text in json.load(sys.stdin):
    try: out.append(plain(tomllib.loads(text)))
    except Exception: out.append(None)
json.dump(out, sys.stdout)
`
	good := []string{
		"", "\n\n", "a = 1", "a.b.c = 1\na.b.d = 2", "[a.b]\nx = 1\n[a]\ny = 2", "[[a.b]]\n[[a.b]]\n[a.b.c]\nz = 1", "'' = 1", "a = ''''x'''''", "a = \"\"\"\\\n\n  x\"\"\"",
		"a = [[1, 2], [\"x\"]]", "a = 0b11", "a = -0", "a = 1e3", "a = 3.0\nb = 1979-05-27 07:32:00.5-07:00", "a = \"\\U0001F600\"", "1.2 = 3", "a = 1\r\nb = 2\r\n",
		"[a]\nb.c = 1\nb.d = 2\n[a.e]", "a = {}", "a = { x.y = 1, x.z = 2 }", "[ a . 'b' ]\nx=1",
	}
	texts := append(good, broken...)
	for i, text := range texts {
		texts[i] = strings.ToValidUTF8(text, "\x01")
	}
	in, _ := json.Marshal(texts)
	cmd := exec.Command(python, "-I", "-c", reader)
	cmd.Stdin = strings.NewReader(string(in))
	raw, err := cmd.Output()
	if err != nil {
		t.Skipf("Python has no TOML reader: %v", err)
	}
	var said []map[string]any
	if err := json.Unmarshal(raw, &said); err != nil {
		t.Fatal(err)
	}
	for i, text := range texts {
		got, err := Parse([]byte(text))
		if (err == nil) != (said[i] != nil) {
			// Two limits of ours that Python does not have.
			if said[i] != nil && (strings.Contains(text, "999999") || strings.Contains(text, "[[[[")) {
				continue
			}
			t.Errorf("%q: error %v, Python says %v", text, err, said[i])
			continue
		}
		if err != nil {
			continue
		}
		mine, _ := json.Marshal(dated(got))
		theirs, _ := json.Marshal(said[i])
		if string(mine) != string(theirs) {
			t.Errorf("%q: read %s, Python %s", text, mine, theirs)
		}
	}
}

func dated(value any) any {
	switch value := value.(type) {
	case Table:
		out := map[string]any{}
		for key, item := range value {
			out[key] = dated(item)
		}
		return out
	case []any:
		out := []any{}
		for _, item := range value {
			out = append(out, dated(item))
		}
		return out
	case Date:
		return "date"
	case float64:
		if math.IsInf(value, 0) || math.IsNaN(value) {
			return nil
		}
	}
	return value
}
