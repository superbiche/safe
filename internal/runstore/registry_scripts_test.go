package runstore

import (
	"strings"
	"testing"
)

func TestScriptIdentity(t *testing.T) {
	for _, spec := range []string{"foo", "x@1.2", "x@1.2.3\n", "x@^2.0.0", "@org/x@tag", "a@b@1.0.0", "a/b@1.2.3", "x@", "x@@1.0.0"} {
		if _, v := ScriptIdentity(spec); v != "" {
			t.Fatal(spec, v)
		}
	}
	if name, v := ScriptIdentity("@Org/Pkg@1.2.3-beta+build"); name != "@org/pkg" || v != "1.2.3-beta+build" {
		t.Fatal(name, v)
	}
}

func TestRegistryScripts(t *testing.T) {
	const head = `{"name":"foo","version":"1.0.0",`
	const dist = `"dist":{"integrity":"sha512-test","shasum":"ignored"}`
	const hooks = `{"prepare":"a & b","install":"echo \"hi\"\n","postinstall":"\u001b[0m","preinstall":"ok"}`
	g, display, err := RegistryScripts([]byte(head+dist+`,"scripts":{"test":false,`+hooks[1:]+"}"), "foo", "1.0.0")
	if err != nil || g.SHA != "sha512-test" || string(g.Scripts) != hooks || !strings.HasPrefix(display, "  prepare: a & b\n  install: ") || !strings.Contains(display, "  preinstall: ok\n") || strings.ContainsAny(display, "\033\r") || strings.Contains(display, "test:") {
		t.Fatal(g, display, err)
	}
	g, display, err = RegistryScripts([]byte(head+`"dist":{"shasum":"old"}}`), "foo", "1.0.0")
	if err != nil || g.SHA != "old" || string(g.Scripts) != "{}" || display != "" {
		t.Fatal(g, display, err)
	}
	for _, raw := range []string{"", head + dist + "} {}", head + dist + `,"name":"other"}`, head + dist + `,"scripts":{"install":3}}`, head + dist + `,"scripts":{"install":"ok","inst\u0061ll":"bad"}}`, head + dist + `,"scripts":[]}`, head + `"dist":{"integrity":"\n"}}`, head + `"dist":{"integrity":123}}`, head + `"scripts":{}}`, head + dist + `,"scripts":{"install":"` + "\xff" + `"}}`, strings.Replace(head, "foo", "bar", 1) + dist + "}", strings.Replace(head, "1.0.0", "2.0.0", 1) + dist + "}"} {
		if g, display, err := RegistryScripts([]byte(raw), "foo", "1.0.0"); err == nil || g != nil || display != "" {
			t.Fatal(raw, g, display)
		}
	}
}
