//go:build linux

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func giveEnvPipe(t *testing.T, cmd *exec.Cmd, entries string) {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reader.Close() })
	if _, err := writer.WriteString(entries); err != nil {
		writer.Close()
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	cmd.ExtraFiles = append(cmd.ExtraFiles, reader)
}

func TestEnvExecUsesOnlyItsPipe(t *testing.T) {
	const token = "test_${HOME}_\\${X}_${UNSET?}_#;=\"'\n"
	cmd := safeCore("env-exec", "--env-fd", "3", "--", "/bin/sh", "-c",
		`[ ! -e /proc/$$/fd/3 ] && [ -z "${AMBIENT+x}" ] && [ "${EMPTY+x}" = x ] &&
		  /usr/bin/cat /proc/$$/cmdline && printf '\001%s' "$TOKEN"`)
	cmd.Env = append(cmd.Env, "AMBIENT=ambient")
	giveEnvPipe(t, cmd, "EMPTY=\x00TOKEN="+token+"\x00")

	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("env-exec failed: %v", err)
	}
	cmdline, value, ok := bytes.Cut(output, []byte{1})
	if !ok || bytes.Contains(cmdline, []byte(token)) || string(value) != token {
		t.Fatal("the token was not carried verbatim only in the environment")
	}
}

func TestEnvExecRejectsMalformedPipeWithoutEchoingInput(t *testing.T) {
	for name, input := range map[string]string{
		"unterminated": "FOO=test-secret",
		"invalid":      "test-secret\x00",
		"duplicate":    "FOO=a\x00FOO=test-secret\x00",
	} {
		t.Run(name, func(t *testing.T) {
			cmd := safeCore("env-exec", "--env-fd", "3", "--", "/bin/true")
			giveEnvPipe(t, cmd, input)
			output, err := cmd.CombinedOutput()
			if failure, ok := err.(*exec.ExitError); !ok || failure.ExitCode() != 125 ||
				bytes.Contains(output, []byte("test-secret")) {
				t.Fatal("malformed environment was accepted or echoed")
			}
		})
	}
}

func TestEnvExecRejectsFileDescriptor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic-env")
	if err := os.WriteFile(path, []byte("FIXTURE=synthetic\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	cmd := safeCore("env-exec", "--env-fd", "3", "--", "/bin/true")
	cmd.ExtraFiles = []*os.File{file}
	output, err := cmd.CombinedOutput()
	if failure, ok := err.(*exec.ExitError); !ok || failure.ExitCode() != 125 ||
		bytes.Contains(output, []byte("synthetic")) {
		t.Fatal("a regular file was accepted or its content was echoed")
	}
}

func TestProjectBindUsesAndClosesEnvironmentPipe(t *testing.T) {
	p := newBindProject(t)
	args := p.args([]string{"--take-lock"},
		`[ ! -e /proc/$$/fd/3 ] && [ "$PIPE_TEST" = "value=verbatim" ] && `+buildTree)
	for i, arg := range args {
		if arg == "--env-file" {
			args[i], args[i+1] = "--env-fd", "3"
			break
		}
	}
	cmd := safeCore(args...)
	giveEnvPipe(t, cmd, "PATH=/usr/bin:/bin\x00PIPE_TEST=value=verbatim\x00")
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("bind failed: %v", err)
	}
	if report := decodeBound(t, output); report.Outcome != "published" {
		t.Fatalf("bind outcome = %s", report.Outcome)
	}
}

func TestParseEnvPreservesEntries(t *testing.T) {
	want := []string{"PATH=/usr/bin:/bin", "EMPTY=", "TOKEN=hello=world\n"}
	env, err := parseEnv([]byte(strings.Join(want, "\x00") + "\x00"))
	if err != nil || !reflect.DeepEqual(env, want) {
		t.Fatalf("parseEnv returned %q, %v", env, err)
	}
}

func TestEnvExecLane(t *testing.T) {
	dir := t.TempDir()
	token := "line\nbreak"
	cmd := safeCore("env-exec", "--env-fd", "3", "--count", "2", "--chdir", dir, "--", "/bin/sh", "-c",
		`[ ! -e /proc/$$/fd/3 ] && [ -z "${AMBIENT+x}" ] &&
		printf '%s\0%s\0%s\0%s\0' "$PWD" "$TOKEN" "$1" "$2" && /usr/bin/cat`,
		"probe", "two words", "")
	cmd.Env = append(cmd.Env, "AMBIENT=ambient")
	cmd.Stdin = strings.NewReader("input")
	giveEnvPipe(t, cmd, "EMPTY=\x00TOKEN="+token+"\x00")
	output, err := cmd.CombinedOutput()
	if err != nil || string(output) != dir+"\x00"+token+"\x00two words\x00\x00input" {
		t.Fatal("wrong process directory, environment, arguments, descriptors or stdin", err)
	}
	for _, tc := range []struct {
		count, dir string
		code       int
	}{
		{"2", dir, 125}, {"0", dir, 2}, {"-1", dir, 2}, {"", dir, 2}, {"1", "", 2}, {"1", filepath.Join(dir, "missing"), 125},
	} {
		cmd := safeCore("env-exec", "--env-fd", "3", "--count", tc.count, "--chdir", tc.dir, "--", "/bin/true")
		giveEnvPipe(t, cmd, "NAME=private-marker\x00")
		output, err := cmd.CombinedOutput()
		if err == nil || cmd.ProcessState.ExitCode() != tc.code || bytes.Contains(output, []byte("private-marker")) {
			t.Fatalf("unexpected execution or diagnostic for %v", tc)
		}
	}
}

func TestEnvExecLaneCount(t *testing.T) {
	for _, entries := range []string{"", "NAME=private-marker\x00OTHER=2\x00"} {
		cmd := safeCore("env-exec", "--env-fd", "3", "--count", "1", "--chdir", ".", "--", "/bin/true")
		giveEnvPipe(t, cmd, entries)
		output, err := cmd.CombinedOutput()
		if err == nil || cmd.ProcessState.ExitCode() != 125 || bytes.Contains(output, []byte("private-marker")) {
			t.Fatal("empty or extra environment accepted or exposed")
		}
	}
	for _, flag := range []string{"--chdir", "--count"} {
		cmd := safeCore("env-exec", "--env-fd", "3", flag, "1", "--", "/bin/true")
		giveEnvPipe(t, cmd, "NAME=1\x00")
		if err := cmd.Run(); err == nil || cmd.ProcessState.ExitCode() != 2 {
			t.Fatalf("accepted unpaired %s", flag)
		}
	}
}
