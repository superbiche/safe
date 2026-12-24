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
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"ssh": "#!/bin/sh\nfor command do :; done\nexport HOME=" + dir + " TMPDIR=" + tmp + "\nexec sh -c \"$command\"\n",
		"scp": "#!/bin/sh\nfor dest do from=$last; last=$dest; done\n[ ! -e " + dir + "/full ] || { echo 'No space left' >&2; exit 1; }\ncp \"$from\" \"${dest#*:}\"\n",
		"exe": agent,
	} {
		if err := os.WriteFile(dir+"/"+name, []byte(text), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	return dir + "/exe", tmp
}

const readsMark = "#!/bin/sh\n# " + AgentCommand + "\nread -r line; mark=${line#*'\"mark\":\"'}; mark=${mark%%'\"'*}\n"

func TestAReplyStartsAtItsMark(t *testing.T) {
	exe, tmp := account(t, readsMark+`echo "motd of the login files"; echo "$mark"; printf 'reply\nmore'`)
	guest, err := (Session{}).Open(context.Background(), 5, "far", exe, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(guest.dir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("the directory: %v %v", info, err)
	}
	var out bytes.Buffer
	if err := guest.Call(context.Background(), map[string]string{"op": "x"}, &out); err != nil || out.String() != "reply\nmore" {
		t.Errorf("%q %v", out.String(), err)
	}
	guest.Close()
	if entries, _ := os.ReadDir(tmp); len(entries) != 0 {
		t.Errorf("%d entries are left there", len(entries))
	}
}

func TestAnAgentThatFailsGivesNoReply(t *testing.T) {
	for name, agent := range map[string]string{
		"no mark":     "#!/bin/sh\necho reply\n",
		"after half":  readsMark + `echo "$mark"; echo half; exit 3`,
		"never ends":  "#!/bin/sh\nyes | head -c 3000000\n",
		"not started": "#!/bin/no-such-shell\n",
	} {
		exe, _ := account(t, agent)
		guest, err := (Session{}).Open(context.Background(), 5, "far", exe, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if err := guest.Call(context.Background(), "x", io.Discard); err == nil {
			t.Errorf("%s: no error", name)
		}
		guest.Close()
	}
}

func TestACopyThatFailsLeavesNoDirectory(t *testing.T) {
	exe, tmp := account(t, "")
	if err := os.WriteFile(tmp+"/../full", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := (Session{}).Open(context.Background(), 5, "far", exe, io.Discard); err == nil || errors.Is(err, ErrUnreachable) {
		t.Error(err)
	}
	if entries, _ := os.ReadDir(tmp); len(entries) != 0 {
		t.Errorf("%d entries are left there", len(entries))
	}
}

func TestACallEndsWithItsCommand(t *testing.T) {
	exe, tmp := account(t, readsMark+`echo "$mark"; echo started > "$TMPDIR/started"; cat > /dev/null`)
	guest, err := (Session{}).Open(context.Background(), 5, "far", exe, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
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
	exe, _ := account(t, "")
	for _, host := range []string{"", "-oProxyCommand=x"} {
		if _, err := (Session{}).Open(context.Background(), 5, host, exe, io.Discard); err == nil {
			t.Errorf("%q", host)
		}
	}
	if text := (&Platform{"Darwin arm64"}).Error(); !strings.Contains(text, "Darwin arm64") {
		t.Error(text)
	}
}
