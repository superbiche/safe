package yamlsubset

import (
	"encoding/json"
	"strings"
	"testing"
)

// shape writes a node as JSON: a quoted scalar has a leading apostrophe.
func shape(n *Node) any {
	switch {
	case n == nil || n.Kind == Null:
		return nil
	case n.Kind == Scalar && n.Quoted:
		return "'" + n.Text
	case n.Kind == Scalar:
		return n.Text
	case n.Kind == List:
		list := []any{}
		for _, item := range n.Items {
			list = append(list, shape(item))
		}
		return list
	}
	fields := map[string]any{}
	for _, key := range n.Keys {
		fields[key] = shape(n.Get(key))
	}
	return fields
}

func TestWhatPackageManagersWrite(t *testing.T) {
	long := "a@1.0.0(" + strings.Repeat("x", 1100) + ")"
	for name, c := range map[string]struct{ text, want string }{
		"empty":          {"", `[null]`},
		"comments alone": {"# a\n\n  # b\n", `[null]`},
		"a pnpm lockfile": {"lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n\nimporters:\n\n  .:\n    dependencies:\n      '@s/a':\n        specifier: ^1.0.0\n        version: 1.0.0(b@2.0.0)\n\n" +
			"packages:\n\n  '@s/a@1.0.0':\n    resolution: {integrity: sha512-aa+/b==, tarball: https://h/x.tgz}\n    engines: {node: '>=18'}\n    cpu: [x64, '!arm']\n    deprecated: |-\n      one\n\n      two\n    hasBin: true\n\nsnapshots:\n\n  '@s/a@1.0.0(b@2.0.0)': {}\n",
			`[{"lockfileVersion":"'9.0","settings":{"autoInstallPeers":"true"},"importers":{".":{"dependencies":{"@s/a":{"specifier":"^1.0.0","version":"1.0.0(b@2.0.0)"}}}},` +
				`"packages":{"@s/a@1.0.0":{"resolution":{"integrity":"sha512-aa+/b==","tarball":"https://h/x.tgz"},"engines":{"node":"'>=18"},"cpu":["x64","'!arm"],"deprecated":"'one\n\ntwo","hasBin":"true"}},"snapshots":{"@s/a@1.0.0(b@2.0.0)":{}}}]`},
		"a Yarn lockfile": {"# generated\n\n__metadata:\n  version: 8\n\n\"a@npm:^1.0.0, a@npm:~1.0.1\":\n  version: 1.0.1\n  resolution: \"a@npm:1.0.1\"\n  checksum: 10c0/ab\n  languageName: node\n",
			`[{"__metadata":{"version":"8"},"a@npm:^1.0.0, a@npm:~1.0.1":{"version":"1.0.1","resolution":"'a@npm:1.0.1","checksum":"10c0/ab","languageName":"node"}}]`},
		"two documents":       {"---\na: 1\n---\nb: 2\n", `[{"a":"1"},{"b":"2"}]`},
		"a long key":          {"a:\n  ? " + long + "\n  : b:\n      c: 1\n    d: 2\n  ? '" + long + "2'\n  : v\n  e: f\n", `[{"a":{"` + long + `":{"b":{"c":"1"},"d":"2"},"` + long + `2":"v","e":"f"}}]`},
		"a list below a key":  {"a:\n- b\n- 'c'\nd: e\n", `[{"a":["b","'c"],"d":"e"}]`},
		"a list of maps":      {"a:\n  - b: 1\n    c: 2\n  - d: 3\n", `[{"a":[{"b":"1","c":"2"},{"d":"3"}]}]`},
		"a comment on a line": {"a: b # c\nd: e#f\ng: # h\n  i: j\n", `[{"a":"b","d":"e#f","g":{"i":"j"}}]`},
		"a flow over lines":   {"a: [b,\n  c, # d\n  ]\ne: {f: 1,\n g: [2]}\n", `[{"a":["b","c"],"e":{"f":"1","g":["2"]}}]`},
		"nulls":               {"a:\nb: ~\nc: null\nd: 'null'\n", `[{"a":null,"b":null,"c":null,"d":"'null"}]`},
		"escapes":             {`a: "b\n\u00e9\x41\"c"` + "\nd: 'it''s'\n", `[{"a":"'b\néA\"c","d":"'it's"}]`},
		"a URL and a range":   {"a: https://h:1/x\nb: '>=1 <2'\nc: workspace:*\n", `[{"a":"https://h:1/x","b":"'>=1 <2","c":"workspace:*"}]`},
		"carriage returns":    {"a: b\r\nc:\r\n  - d\r\n", `[{"a":"b","c":["d"]}]`},
		"tabs around colons":  {"a\t: 1\n'b'\t:\t2\nc:\t3\t# note\nd: {e\t:\t4}\n", `[{"a":"1","b":"2","c":"3","d":{"e":"4"}}]`},
		"comment with tab":    {"a\t# b: c\n", `["a"]`},
	} {
		documents, err := Parse([]byte(c.text))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		got := []any{}
		for _, document := range documents {
			got = append(got, shape(document))
		}
		var want any
		if err := json.Unmarshal([]byte(strings.ReplaceAll(c.want, "\n", `\n`)), &want); err != nil {
			t.Fatalf("%s: the expectation: %v", name, err)
		}
		a, _ := json.Marshal(got)
		b, _ := json.Marshal(want)
		if string(a) != string(b) {
			t.Errorf("%s:\n got %s\nwant %s", name, a, b)
		}
	}
}

func TestWhatReadersDisagreeOnIsAnError(t *testing.T) {
	for name, text := range map[string]string{
		"an anchor":                "a: &x b\n",
		"an alias":                 "a: *x\n",
		"a tag":                    "a: !!str b\n",
		"a merge key":              "a:\n  <<: b\n",
		"a repeated key":           "a: b\na: c\n",
		"a repeated key with tab":  "a: b\na\t: c\n",
		"a repeated key in a flow": "a: {b: 1, b: 2}\n",
		"a repeated quoted key":    "a: b\n'a': c\n",
		"a tab in the indentation": "a:\n\tb: c\n",
		"a tab after a dash":       "-\ta\n",
		"a tab inside a list item": "- \ta\n",
		"a tab after a second key": "a: b:\tc\n",
		"an end mark with tab":     "a: b\n...\t# end\n",
		"a plain over two lines":   "a: b\n  c\n",
		"a quote over two lines":   "a: 'b\n  c'\n",
		"a second key":             "a: b: c\n",
		"a key deeper than others": "a: 1\n  b: 2\n",
		"text after a quote":       "a: 'b' c\n",
		"a flow that does not end": "a: [b\n",
		"a flow without a comma":   "a: ['b' 'c']\n",
		"a directive":              "%YAML 1.1\na: b\n",
		"an end mark":              "a: b\n...\n",
		"a value on the mark":      "--- a\n",
		"a block with an indent":   "a: |2\n   b\n",
		"a line that is no key":    "a: b\nc\n",
		"a shallower stray line":   "  a: b\nc: d\n",
		"a control character":      "a: b\x01\n",
		"a line separator":         "a: b\u2028c: d\n",
		"bytes that are no text":   "a: \xff\n",
		"a byte-order mark":        "\uFEFFa: b\n",
		"a reserved character":     "a: @b\n",
		"a bad escape":             `a: "\q"` + "\n",
		"a short escape":           `a: "\u12"` + "\n",
		"a surrogate":              `a: "\ud800"` + "\n",
		"a deep nest":              "a: " + strings.Repeat("[", 100) + strings.Repeat("]", 100) + "\n",
	} {
		if documents, err := Parse([]byte(text)); err == nil {
			t.Errorf("%s: it was read as %v", name, shape(documents[0]))
		}
	}
}

func TestAnAbsentNodeAnswers(t *testing.T) {
	documents, err := Parse([]byte("a: true\nb: 'true'\nc: []\nd: [x, [y]]\ne: yes\n"))
	if err != nil {
		t.Fatal(err)
	}
	n := documents[0]
	if n.Get("z", "y") != nil || n.Get("a", "b") != nil || n.Get("z").String() != "" || !n.Get("z").Empty() || !n.Get("c").Empty() || n.Get("a").Empty() {
		t.Error("an absent node does not read as one")
	}
	for key, want := range map[string]bool{"a": true, "b": false, "e": false, "z": false} {
		if _, ok := n.Get(key).Bool(); ok != want {
			t.Errorf("%s is a boolean: %v", key, ok)
		}
	}
	if _, ok := n.Get("d").Strings(); ok {
		t.Error("a list that holds a list is not one of texts")
	}
}

func FuzzParse(f *testing.F) {
	for _, seed := range []string{"a: b\n", "a: [b, {c: d}]\n", "- a\n- b: c\n", "? a\n: b\n", "a: |-\n  b\n", "'a': \"b\\n\"\n"} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) { Parse(raw) })
}
