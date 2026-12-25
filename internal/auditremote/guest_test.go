package auditremote

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

// account stands in for ssh and scp: both run on this machine, in a temporary
// directory of the test. agent is the program that is copied.
func account(t *testing.T, agent string) (exe, tmp string) {
	t.Helper()
	dir := t.TempDir()
	tmp = dir + "/tmp"
	record := "printf '%s ' \"HOME=$HOME\" \"SOCK=$SSH_AUTH_SOCK\" \"${0##*/}\" \"$@\" >> " + dir + "/log; echo >> " + dir + "/log\n"
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"ssh": "#!/bin/sh\n" + record + "for command do :; done\nexport HOME=" + dir + " TMPDIR=" + tmp + "\nexec sh -c \"$command\"\n",
		"scp": "#!/bin/sh\n" + record + "for dest do from=$last; last=$dest; done\n[ ! -e " + dir + "/full ] || { echo 'No space left' >&2; exit 1; }\ncp \"$from\" \"${dest#*:}\"\n",
		"exe": agent,
	} {
		if err := os.WriteFile(dir+"/"+name, []byte(text), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	return dir + "/exe", tmp
}

// open is a session that also copies the program.
func open(t *testing.T, exe string) *Guest {
	t.Helper()
	guest, err := (Session{}).Open(t.Context(), 5, "far", nil, io.Discard)
	if err == nil {
		err = guest.Load(t.Context(), exe)
	}
	if err != nil {
		t.Fatal(err)
	}
	return guest
}

func empty(t *testing.T, dir string) {
	t.Helper()
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("%d entries are left there", len(entries))
	}
}

const readsMark = "#!/bin/sh\n# " + AgentCommand + "\nread -r line; mark=${line#*'\"mark\":\"'}; mark=${mark%%'\"'*}\n"

func TestAReplyStartsAtItsMark(t *testing.T) {
	exe, tmp := account(t, readsMark+`echo "motd of the login files"; echo "$mark"; printf 'reply\nmore'`)
	guest := open(t, exe)
	info, err := os.Stat(guest.dir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("the directory: %v %v", info, err)
	}
	var out bytes.Buffer
	if err := guest.Call(context.Background(), map[string]string{"op": "x"}, &out); err != nil || out.String() != "reply\nmore" {
		t.Errorf("%q %v", out.String(), err)
	}
	guest.Close()
	empty(t, tmp)
}

func TestAnAgentThatFailsGivesNoReply(t *testing.T) {
	for name, agent := range map[string]string{
		"no mark":     "#!/bin/sh\necho reply\n",
		"after half":  readsMark + `echo "$mark"; echo half; exit 3`,
		"never ends":  "#!/bin/sh\nyes | head -c 3000000\n",
		"not started": "#!/bin/no-such-shell\n",
	} {
		exe, _ := account(t, agent)
		guest := open(t, exe)
		if err := guest.Call(context.Background(), "x", io.Discard); err == nil {
			t.Errorf("%s: no error", name)
		}
		guest.Close()
	}
}

func TestTheClientsGetTheSessionAndNothingToAsk(t *testing.T) {
	exe, tmp := account(t, "")
	t.Setenv("SSH_AUTH_SOCK", "/the/caller.sock")
	guest, err := (Session{Home: "/the/operator", Socket: "/the/operator.sock"}).Open(t.Context(), 17, "far", nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if err := guest.Load(t.Context(), exe); err != nil {
		t.Fatal(err)
	}
	guest.Close()
	raw, err := os.ReadFile(tmp + "/../log")
	if err != nil {
		t.Fatal(err)
	}
	const session, options = "HOME=/the/operator SOCK=/the/operator.sock ", "-o BatchMode=yes -o ConnectTimeout=17 -o ConnectionAttempts=1 "
	calls := strings.Split(strings.TrimSpace(string(raw)), "\n")
	want := []string{"ssh " + options + "-- far sh -c ", "scp " + options + "-q -- " + exe + " far:" + guest.dir + "/safe-core", "ssh " + options + "-- far rm -rf -- '" + guest.dir + "'"}
	if len(calls) != len(want) {
		t.Fatalf("%q", calls)
	}
	for i, call := range calls {
		if !strings.HasPrefix(call, session+want[i]) {
			t.Errorf("%q\nis not %q", call, session+want[i])
		}
	}
}

func TestTheToolsAreLookedUpWhereTheScanDoes(t *testing.T) {
	_, tmp := account(t, "")
	home := tmp + "/.."
	for _, dir := range []string{"/.local/bin", "/on-the-path"} {
		if err := os.MkdirAll(home+dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{"/.local/bin/tool-a", "/on-the-path/tool-c"} {
		if err := os.WriteFile(home+file, []byte("#!/bin/sh\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	const profile = "PATH=$HOME/on-the-path:/usr/bin:/bin; echo tool-b; "
	for text, want := range map[string]string{profile: "tool-b tool-d", profile + "exit 3": ""} {
		if err := os.WriteFile(home+"/.profile", []byte(text+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		guest, err := (Session{}).Open(t.Context(), 5, "far", []string{"tool-a", "tool-b", "tool-c", "tool-d"}, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(guest.Lacks, " "); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
		guest.Close()
	}
}

// What the machine answers names the directory that is copied to and removed.
func TestOnlyTheDirectoryOfMktempIsUsed(t *testing.T) {
	_, tmp := account(t, "")
	ssh := tmp + "/../ssh"
	const good = "/tmp/safe-audit.123456abcdef"
	for _, answer := range []string{"", "/tmp", "/tmp/../" + good, good + "/..", "x" + good, good + "\nbye", strings.Repeat("x", 8192)} {
		script := "#!/bin/sh\nfor command do :; done\necho \"$command\" >> " + tmp + "/ran\ncat <<'EOF'\n" + answer + "\nEOF\n"
		if err := os.WriteFile(ssh, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := (Session{}).Open(t.Context(), 5, "far", nil, io.Discard); err == nil || errors.Is(err, ErrUnreachable) {
			t.Errorf("%.40q: %v", answer, err)
		}
	}
	if ran, _ := os.ReadFile(tmp + "/ran"); strings.Contains(string(ran), "rm -rf") {
		t.Errorf("a directory of another form was removed: %s", ran)
	}
}

func TestADirectoryThatStaysIsNamed(t *testing.T) {
	exe, tmp := account(t, "")
	guest := open(t, exe)
	var said bytes.Buffer
	guest.stderr = &said
	if err := os.WriteFile(tmp+"/../ssh", []byte("#!/bin/sh\nexit 255\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	guest.Close()
	if !strings.Contains(said.String(), "could not remove "+guest.dir+" on far") {
		t.Errorf("%q", said.String())
	}
}

func TestACopyThatFailsOrIsStoppedLeavesNoDirectory(t *testing.T) {
	exe, tmp := account(t, "")
	stopped, stop := context.WithCancel(t.Context())
	stop()
	for name, tc := range map[string]struct {
		ctx  context.Context
		full bool
	}{"full": {t.Context(), true}, "stopped": {stopped, false}} {
		guest, err := (Session{}).Open(t.Context(), 5, "far", nil, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(tmp + "/../full")
		if tc.full {
			if err := os.WriteFile(tmp+"/../full", nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := guest.Load(tc.ctx, exe); err == nil {
			t.Errorf("%s: no error", name)
		}
		guest.Close()
		empty(t, tmp)
	}
}

func TestACallEndsWithItsCommand(t *testing.T) {
	exe, tmp := account(t, readsMark+`echo "$mark"; echo started > "$TMPDIR/started"; cat > /dev/null`)
	guest := open(t, exe)
	defer guest.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	go func() {
		for ctx.Err() == nil {
			if _, err := os.Stat(tmp + "/started"); err == nil {
				cancel()
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	if err := guest.Call(ctx, "x", io.Discard); err == nil || !errors.Is(ctx.Err(), context.Canceled) {
		t.Error("a call that was stopped has an answer", err, ctx.Err())
	}
}

func TestTheHostIsNeverAnOption(t *testing.T) {
	account(t, "")
	for _, host := range []string{"", "-oProxyCommand=x"} {
		if _, err := (Session{}).Open(t.Context(), 5, host, nil, io.Discard); err == nil {
			t.Errorf("%q", host)
		}
	}
	if text := (&Platform{"Darwin arm64"}).Error(); !strings.Contains(text, "Darwin arm64") {
		t.Error(text)
	}
}
