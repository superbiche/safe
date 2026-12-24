package auditremote

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// AgentCommand is the hidden command of safe-core that a copy of it runs on
// another machine.
const AgentCommand = "scan-agent"

// Guest is a private directory on another machine that holds a copy of this
// program, for the time of one command. Nothing is installed there.
type Guest struct {
	client
	dir string
}

// ErrUnreachable is ssh's own failure: no connection, or no authentication.
var ErrUnreachable = errors.New("host unreachable")

// Platform is another machine this binary cannot run on.
type Platform struct{ System string }

func (p *Platform) Error() string {
	return fmt.Sprintf("it runs %s, and this safe is built for %s/%s: a scan starts this same program there", p.System, runtime.GOOS, runtime.GOARCH)
}

// Request is one line of JSON on the agent's stdin.
type Request struct {
	// Mark comes before the reply on its stdout, after whatever the login
	// files of the account print.
	Mark string          `json:"mark"`
	Body json.RawMessage `json:"body"`
}

// Open copies the program exe to a new directory of the host. seconds is the
// connection timeout.
func (s Session) Open(ctx context.Context, seconds int, host, exe string, stderr io.Writer) (*Guest, error) {
	if host == "" || host[0] == '-' || seconds <= 0 {
		return nil, os.ErrInvalid
	}
	g := &Guest{client: client{s, host, strconv.Itoa(seconds), stderr}}
	var answer reply
	err := g.ssh(ctx, false, "sh -c "+quote(prepare()), nil, &answer)
	if err != nil {
		if exit := new(exec.ExitError); errors.As(err, &exit) && exit.ExitCode() == 255 && ctx.Err() == nil {
			return nil, ErrUnreachable
		}
		return nil, err
	}
	// The files a login shell reads can print lines of their own before it.
	last := strings.TrimSuffix(answer.String(), "\n")
	last = last[strings.LastIndexByte(last, '\n')+1:]
	if system, ok := strings.CutPrefix(last, "other "); ok {
		return nil, &Platform{strings.Map(printable, system)}
	}
	if !temporary.MatchString(last+"\n") || path.Clean(last) != last {
		return nil, errors.New("invalid temporary path")
	}
	g.dir = last
	if _, err := g.Put(ctx, exe, "safe-core"); err != nil {
		g.Close()
		return nil, err
	}
	return g, nil
}

func printable(r rune) rune {
	if r < ' ' || r > '~' {
		return -1
	}
	return r
}

// prepare makes the directory only where the program can run.
func prepare() string {
	system := map[string]string{"linux": "Linux", "darwin": "Darwin", "freebsd": "FreeBSD"}[runtime.GOOS]
	machines := map[string][]string{"amd64": {"x86_64", "amd64"}, "arm64": {"aarch64", "arm64"}}[runtime.GOARCH]
	if machines == nil {
		machines = []string{runtime.GOARCH}
	}
	var cases []string
	for _, machine := range machines {
		cases = append(cases, quote(system+" "+machine))
	}
	return `system=$(uname -sm) || exit 1; case "$system" in ` + strings.Join(cases, "|") + `) ` + allocate + ` ;; *) printf 'other %s\n' "$system" ;; esac`
}

// Put copies a file of this machine to the directory and returns its path
// there. Only the owner can read or run it.
func (g *Guest) Put(ctx context.Context, file, name string) (string, error) {
	file, err := filepath.Abs(file)
	if err != nil {
		return "", err
	}
	dest := g.dir + "/" + name
	return dest, g.run(ctx, "scp", false, nil, io.Discard, file, g.host+":"+dest)
}

// Call sends a request to the agent and writes its reply to out.
//
// The agent's stdin stays open until it is done: when this program or the
// connection ends first, the agent reads the end of its stdin and stops the
// scanners it started.
func (g *Guest) Call(ctx context.Context, body any, out io.Writer) error {
	request := Request{Mark: "safe-" + rand.Text()}
	var err error
	if request.Body, err = json.Marshal(body); err != nil {
		return err
	}
	line, err := json.Marshal(request)
	if err != nil {
		return err
	}
	in, feed, err := os.Pipe()
	if err != nil {
		return err
	}
	defer feed.Close()
	// A login shell, so that the scanners are found where the account finds
	// them.
	program := g.dir + "/safe-core"
	command := "chmod 700 " + program + " && if command -v bash >/dev/null 2>&1; then exec bash -lc 'exec " + program + " " + AgentCommand + "'; else exec sh -lc 'exec " + program + " " + AgentCommand + "'; fi"
	answer := &after{mark: []byte(request.Mark + "\n"), out: out}
	cmd := g.command(ctx, "ssh", false, in, answer, g.host, "sh -c "+quote(command))
	err = cmd.Start()
	in.Close()
	if err != nil {
		return err
	}
	go func() { _, _ = feed.Write(append(line, '\n')) }()
	if err := cmd.Wait(); err != nil {
		return err
	}
	if !answer.found {
		return errors.New("the program gave no reply there")
	}
	return ctx.Err()
}

// Close removes the directory. The context of the command may be over, so the
// attempt has its own limit.
func (g *Guest) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if g.ssh(ctx, false, "rm -rf -- "+quote(g.dir), nil, io.Discard) != nil {
		fmt.Fprintf(g.stderr, "safe audit: could not remove %s on %s\n", g.dir, g.host)
	}
}

// after passes on what follows the mark.
type after struct {
	mark  []byte
	out   io.Writer
	held  []byte
	found bool
}

const noise = 1 << 20 // what login files can print

func (a *after) Write(p []byte) (int, error) {
	if a.found {
		return a.out.Write(p)
	}
	a.held = append(a.held, p...)
	at := bytes.Index(a.held, a.mark)
	if at < 0 {
		if len(a.held) > noise {
			return 0, errors.New("no reply")
		}
		return len(p), nil
	}
	a.found = true
	rest := a.held[at+len(a.mark):]
	a.held = nil
	if _, err := a.out.Write(rest); err != nil {
		return 0, err
	}
	return len(p), nil
}
