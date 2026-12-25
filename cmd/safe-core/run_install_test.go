package main

import (
	"bytes"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runcli"
	"github.com/superbiche/safe/internal/runprobe"
)

func TestNativeInstallInvalid(t *testing.T) {
	home := t.TempDir()
	useRoots(t, home)
	for _, words := range [][]string{nil, {"--proxy"}, {"--"}, {""}, {"@scope/"}, {"a@"}, {"bad name"}, {"x%20"}, {"K"}} {
		args := []string{"--no-init", "install"}
		if len(words) > 0 && words[0] != "--proxy" {
			args = append(args, "ok@1.2.3")
		}
		in := strings.NewReader("caller")
		var out, diag bytes.Buffer
		rc := startRunner("safe-run", nil, append(args, words...), in, &out, &diag)
		if rc != 1 || in.Len() != 6 || out.Len() != 0 || diag.Len() == 0 || strings.Contains(diag.String(), "podman") {
			t.Fatal(words, rc, diag.String())
		}
	}
	if files, err := os.ReadDir(home); err != nil || len(files) != 0 {
		t.Fatal(files, err)
	}
}

func TestInstallSandbox(t *testing.T) {
	for _, tc := range []struct {
		name    string
		flags   []string
		config  string
		rc      int
		message string
		calls   string
	}{
		{"strict", nil, "{}", 17, "networking disabled", "image\nrun\n"},
		{"proxy", []string{"--network", "--proxy", "--write", "--allow-scripts"}, "{}", 17, "container message", "image\nrun\n"},
		{"reset", []string{"-w", "-n", "--proxy", "--strict"}, "{}", 17, "networking disabled", "image\nrun\n"},
		{"secret", nil, "{}", 1, "refusing to expose", ""},
		{"explicit", []string{"--allow-secrets"}, "{}", 17, "networking disabled", "image\nrun\n"},
		{"missing", nil, "{}", 1, "container image not pulled", "image\n"},
		{"audit", nil, "{}", 1, "cannot append", "image\n"},
		{"broken", nil, "{} {}", 100, "cannot read runner configuration", ""},
		{"fallback", nil, `{"sandbox":{"pids_limit":2,"memory":"512M","ulimit_nofile":256}}`, 17, "invalid sandbox.pids_limit=2; using default 256", "image\nrun\n"},
		{"limits", nil, `{"sandbox":{"pids_limit":"018","memory":"16G","cpus":"0.5","ulimit_nofile":"064:066","timeout_seconds":"030"}}`, 17, "container message", "image\nrun\n"},
		{"defaults", nil, `{"sandbox":{"pids_limit":"18446744073709551632","memory":"255m","cpus":"0.1","ulimit_nofile":"65:64","timeout_seconds":3601}}`, 17, "container message", "image\nrun\n"},
		{"invalid limit", nil, `{"sandbox":{"memory":"1g\u0000"}}`, 100, "cannot read runner configuration", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Chdir(dir)
			r := roots.Roots{Home: dir, Cache: dir + "/cache", Config: dir + "/config", Data: dir + "/data"}
			for _, d := range []string{"config/run", "data/run"} {
				if err := os.MkdirAll(d, 0700); err != nil {
					t.Fatal(err)
				}
			}
			write := func(file, text string) {
				t.Helper()
				if err := os.WriteFile(file, []byte(text), 0700); err != nil {
					t.Fatal(err)
				}
			}
			write("config/run/config.json", tc.config)
			if tc.name == "secret" || tc.name == "explicit" {
				write(".npmrc", "private fixture")
			}
			if tc.name == "missing" {
				write("missing", "")
			}
			if tc.name == "audit" {
				if err := os.Mkdir("data/run/audit.log", 0700); err != nil {
					t.Fatal(err)
				}
			}
			write("package.json", `{"engines":{"node":"^22.0.0"}}`)
			if tc.name == "strict" {
				write("package.json", `{"engines":{"node":22}}`)
			}
			write("engine", `#!/bin/sh
echo "$1" >>calls
[ "$PATH" = /usr/bin:/bin ] && [ "$HOME" = "$PWD" ] && [ -z "$CONTAINER_HOST" ] || exit 80
if [ "$1" = image ]; then
 [ "$2" = exists ] && [ "$3" = docker.io/library/node:22 ] && [ ! -f missing ]
 exit
fi
test -s data/run/audit.log || exit 81
printf '%s\0' "$@" >args
printf '%s' "$HTTPS_PROXY" >proxy
printf 'payload\0'
echo 'container message' >&2
exit 17
`)
			t.Setenv("HTTPS_PROXY", "http://fixture.invalid")
			t.Setenv("CONTAINER_HOST", "other")
			p, _ := runcli.InstallOperands(tc.flags)
			words := []string{"first@1.2.3", "@org/test@x @y\nz", "first@1.2.3"}
			var out, diag bytes.Buffer
			rc := installSandbox(r, p, words, dir+"/engine", nil, &out, &diag)
			if rc != tc.rc || !strings.Contains(diag.String(), tc.message) {
				t.Fatal(rc, diag.String())
			}
			calls, _ := os.ReadFile("calls")
			if string(calls) != tc.calls {
				t.Fatal(string(calls))
			}
			if rc != 17 {
				if out.Len() != 0 {
					t.Fatal(out.String())
				}
				return
			}
			args, err := os.ReadFile("args")
			if err != nil || !bytes.HasSuffix(args, []byte(strings.Join(words, "\x00")+"\x00")) || out.String() != "payload\x00" {
				t.Fatal(err, string(args))
			}
			switch tc.name {
			case "limits":
				if strings.Contains(diag.String(), "invalid sandbox.") || !bytes.Contains(args, []byte("\x00--pids-limit=018\x00--memory=16g\x00--cpus=0.5\x00--ulimit\x00nofile=064:066\x00--timeout=030\x00")) {
					t.Fatal(string(args), diag.String())
				}
			case "defaults":
				cpus := strconv.Itoa(min(runtime.NumCPU(), 2))
				warnings := runWarning + "invalid sandbox.pids_limit=18446744073709551632; using default 256\n" +
					runWarning + "invalid sandbox.memory=255m; using default 2g\n" +
					runWarning + "invalid sandbox.cpus=0.1; using default " + cpus + "\n" +
					runWarning + "invalid sandbox.ulimit_nofile=65:64; using default 1024:1024\n" +
					runWarning + "invalid sandbox.timeout_seconds=3601; using default 300\n"
				if strings.Count(diag.String(), "invalid sandbox.") != 5 || !strings.Contains(diag.String(), warnings) ||
					!bytes.Contains(args, []byte("\x00--pids-limit=256\x00--memory=2g\x00--cpus="+cpus+"\x00--ulimit\x00nofile=1024:1024\x00--timeout=300\x00")) {
					t.Fatal(string(args), diag.String())
				}
			}
			proxy, _ := os.ReadFile("proxy")
			if p.Network != (len(proxy) > 0) || p.Network == bytes.Contains(args, []byte("--network=none\x00")) || p.Scripts == bytes.Contains(args, []byte("--ignore-scripts\x00")) {
				t.Fatal(string(args))
			}
			if !p.Write && !bytes.Contains(args, []byte(":/work:Z,ro\x00")) {
				t.Fatal(string(args))
			}
			log, err := os.ReadFile("data/run/audit.log")
			if err != nil || bytes.Count(log, []byte("\n")) != 1 || !bytes.Contains(log, []byte(" | SANDBOX | non-tty | ")) {
				t.Fatal(err, string(log))
			}
		})
	}
}

func TestInstallPodmanEnvironment(t *testing.T) {
	t.Setenv("ALL_PROXY", "unused")
	t.Setenv("CONTAINERS_CONF", "unused")
	t.Setenv("SSL_CERT_FILE", "unused")
	t.Setenv("HTTP_PROXY", "http://fixture.invalid")
	for _, proxy := range []bool{false, true} {
		env := strings.Join(runprobe.PodmanEnvironment(roots.Roots{Home: t.TempDir()}, nil, sandboxProxies(true, proxy)), "\n")
		if strings.Contains(env, "unused") || strings.Contains(env, "HTTP_PROXY=http://fixture.invalid") != proxy {
			t.Fatal("unexpected proxy or container environment")
		}
	}
}

func TestMountSecretNames(t *testing.T) {
	dir := t.TempDir()
	for _, file := range []string{".env", ".env.local", ".env.production", ".env.development", ".envrc", "credentials.json", "gha-credentials.json", ".npmrc", ".aws/credentials"} {
		if file == ".aws/credentials" {
			if err := os.Mkdir(dir+"/.aws", 0700); err != nil {
				t.Fatal(err)
			}
		}
		path := dir + "/" + file
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if allowProjectMount(dir, false, io.Discard) {
			t.Fatal(file)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
}
