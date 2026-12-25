package main

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"github.com/superbiche/safe/internal/runprobe"
)

// A key with a passphrase, or on a card, is asked for by pinentry on the
// terminal that GPG names. GPG knows it from its stdin alone.
func TestSigningAsksAtTheTerminal(t *testing.T) {
	home, gpg := fixtureGPG(t)
	useRoots(t, home)
	r, _ := loadRoots()
	keys := home + "/fixture-keys"
	asked := home + "/asked"
	pinentry := "#!/bin/sh\necho 'OK ready'\nwhile read -r line; do\n  echo \"$line\" >> " + asked + "\n  case $line in GETPIN) echo 'D fixture';; esac\n  echo OK\ndone\n"
	for path, text := range map[string]string{home + "/pinentry": pinentry, keys + "/gpg-agent.conf": "pinentry-program " + home + "/pinentry\n"} {
		if err := os.WriteFile(path, []byte(text), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	const user = "Locked <locked@example.invalid>"
	gpg("--pinentry-mode", "loopback", "--passphrase", "fixture", "--quick-generate-key", user, "ed25519", "sign", "0")
	forget := func() {
		if out, err := gpgconf(keys, home, "--kill", "gpg-agent"); err != nil {
			t.Fatal(string(out), err)
		}
	}
	forget() // the agent remembers the passphrase of a key it made

	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	var unlock, number int32
	for request, at := range map[uintptr]*int32{syscall.TIOCSPTLCK: &unlock, syscall.TIOCGPTN: &number} {
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), request, uintptr(unsafe.Pointer(at))); errno != 0 {
			t.Fatal(errno)
		}
	}
	name := fmt.Sprintf("/dev/pts/%d", number)
	terminal, err := os.OpenFile(name, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer terminal.Close()
	stdin := os.Stdin
	os.Stdin = terminal
	defer func() { os.Stdin = stdin }()

	document := []byte(strings.Repeat("a document larger than a pipe holds\n", 4000))
	sig, err := runprobe.SignExport(r, keys, "locked@example.invalid", document)
	said, _ := os.ReadFile(asked)
	if err != nil || !strings.Contains(string(said), "OPTION ttyname="+name+"\n") {
		t.Fatalf("%v, pinentry was told:\n%s", err, said)
	}
	for path, content := range map[string][]byte{home + "/document": document, home + "/document.asc": sig} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	gpg("--verify", home+"/document.asc", home+"/document")
}
