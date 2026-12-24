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
	"regexp"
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
	// Lacks names the tools of Open that the account does not find.
	Lacks []string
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

// Open makes the directory on the host. seconds is the connection timeout.
// tools are looked up there at the same time, so that the operator can read
// which ones are missing before Load sends anything.
func (s Session) Open(ctx context.Context, seconds int, host string, tools []string, stderr io.Writer) (*Guest, error) {
	if host == "" || host[0] == '-' || seconds <= 0 {
		return nil, os.ErrInvalid
	}
	g := &Guest{client: client{session: s, host: host, timeout: strconv.Itoa(seconds), stderr: stderr}}
	var answer reply
	err := g.ssh(ctx, "sh -c "+quote(prepare(tools)), &answer)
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
	dir, found, _ := strings.Cut(last, " ")
	if !temporary.MatchString(dir) || path.Clean(dir) != dir {
		return nil, errors.New("invalid temporary path")
	}
	g.dir = dir
	if set, err := strconv.Atoi(found); err == nil && set >= probed {
		for i, tool := range tools {
			if (set-probed)>>i&1 == 1 {
				g.Lacks = append(g.Lacks, tool)
			}
		}
	}
	return g, nil
}

// Load copies the program exe to the directory. Call needs it.
func (g *Guest) Load(ctx context.Context, exe string) error {
	_, err := g.Put(ctx, exe, program)
	return err
}

const program = "safe-core"

// temporary is what mktemp is asked for there. Only a path of that form is
// copied to, and removed.
var temporary = regexp.MustCompile(`^(/[A-Za-z0-9._-]+)*/safe-audit\.[A-Za-z0-9]{12}$`)

const allocate = `base="${TMPDIR:-/tmp}"; dir=$(mktemp -d "${base%/}/safe-audit.XXXXXXXXXXXX") || exit 1`

// reply is a short text of the other machine.
type reply struct{ strings.Builder }

func (r *reply) Write(b []byte) (int, error) {
	if r.Len()+len(b) > 4096 {
		return 0, errors.New("oversized reply")
	}
	return r.Builder.Write(b)
}

func printable(r rune) rune {
	if r < ' ' || r > '~' {
		return -1
	}
	return r
}

// probed is added to the set of missing tools in an exit status, so that a
// shell which fails for a reason of its own says nothing about them.
const probed = 64

// prepare makes the directory only where the program can run, and prints its
// path with the status of the tool lookup.
func prepare(tools []string) string {
	system := map[string]string{"linux": "Linux", "darwin": "Darwin", "freebsd": "FreeBSD"}[runtime.GOOS]
	machines := map[string][]string{"amd64": {"x86_64", "amd64"}, "arm64": {"aarch64", "arm64"}}[runtime.GOARCH]
	if machines == nil {
		machines = []string{runtime.GOARCH}
	}
	var cases []string
	for _, machine := range machines {
		cases = append(cases, quote(system+" "+machine))
	}
	return `system=$(uname -sm) || exit 1; case "$system" in ` + strings.Join(cases, "|") + `) ` + allocate + `; ` +
		login(lookup(tools)) + ` </dev/null >/dev/null 2>&1; printf '%s %s\n' "$dir" "$?" ;; *) printf 'other %s\n' "$system" ;; esac`
}

// lookup looks where the copy of the program will (treescan.visitor): the PATH
// of the account, then the usual install directories.
func lookup(tools []string) string {
	text := `PATH="$PATH:$HOME/.local/bin:$HOME/.npm-global/bin:$HOME/go/bin:$HOME/.cargo/bin:$HOME/.local/share/mise/shims"; n=` + strconv.Itoa(probed)
	for i, tool := range tools {
		text += `; command -v ` + tool + ` || n=$((n+` + strconv.Itoa(1<<i) + `))`
	}
	return text + `; exit $n`
}

// login runs a command in a login shell, so that the scanners are found where
// the account finds them.
func login(command string) string {
	return `if command -v bash >/dev/null 2>&1; then bash -lc ` + quote(command) + `; else sh -lc ` + quote(command) + `; fi`
}

// Put copies a file of this machine to the directory and returns its path
// there. Only the owner can read or run it.
func (g *Guest) Put(ctx context.Context, file, name string) (string, error) {
	file, err := filepath.Abs(file)
	if err != nil {
		return "", err
	}
	dest := g.dir + "/" + name
	return dest, g.command(ctx, "scp", nil, io.Discard, file, g.host+":"+dest).Run()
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
	exe := g.dir + "/" + program
	command := "chmod 700 " + exe + " && " + login("exec "+exe+" "+AgentCommand)
	answer := &after{mark: []byte(request.Mark + "\n"), out: out}
	cmd := g.command(ctx, "ssh", in, answer, g.host, "sh -c "+quote(command))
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
	if g.ssh(ctx, "rm -rf -- "+quote(g.dir), io.Discard) != nil {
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
