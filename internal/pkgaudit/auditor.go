// Package pkgaudit audits packages before they are installed. It finds the
// versions a package manager would install, reads what the advisory database,
// Socket, the registry and the operator's own stores say of them, has
// internal/verdict decide, and turns the decision into a report and an exit
// status.
//
// One value goes through the whole audit, from the readings to the last line.
// An answer that is missing or not understood is never taken for a clean one:
// it is an infrastructure failure, said as one.
package pkgaudit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/superbiche/safe/internal/auditcli"
	"github.com/superbiche/safe/internal/audittool"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/kev"
)

// Exit statuses of a package audit. The install gates read them
// (docs/agents.md).
const (
	exitGO             = 0
	exitWarn           = 10 // a finding the operator can accept
	exitInfra          = 11 // only missing answers
	exitRateLimit      = 12 // only Socket's rate limit
	exitConsent        = 13 // a Socket check waits for the operator's yes
	exitPending        = 14 // Socket has not finished a fresh release
	exitTolerated      = 15 // allowed by a grant or by the configuration
	exitFollowedGrant  = 16 // allowed by a grant another machine signed
	exitBlockCovered   = 17 // blocked, with an override recorded here
	exitBlock          = 20
	exitFollowed       = 21 // another machine installed this exact artifact
	exitLocalApproval  = 22 // the operator already accepted this artifact here
	exitInfrastructure = 30 // no verdict at all
)

// Peers are the parts of an audit that belong to other machines. They are
// functions so that this package needs nothing of the export's transport.
type Peers struct {
	// Decisions are what the install peers decided, from their verified
	// statements.
	Decisions func() []PeerDecision
	// Publish states this machine's own decisions to them.
	Publish func()
}

// Auditor is one run of a package command.
type Auditor struct {
	host   *host.Host
	tools  *audittool.Finder
	lead   auditcli.Lead
	peers  Peers
	noInit bool // the caller asked that no store is created
	// ownHelper: the program that hands over Socket's login is taken from the
	// operator's locations, never from the caller's PATH.
	ownHelper bool
	// bodyInFile keeps what is asked out of the arguments of curl, whatever
	// its size.
	bodyInFile        bool
	publicObservation bool // limit public advisory responses read for Sas

	// request is curl, unless a test answers in its place.
	request func(stderr io.Writer, args ...string) ([]byte, error)

	ctx     context.Context
	stop    context.CancelFunc
	scratch string
	now     func() time.Time

	policy    *policy
	blocks    *blocklist
	catalog   *kev.Catalog
	kevNote   string
	kevLoaded bool
	decisions []PeerDecision
	peersRead bool
}

// New starts a run. Close it.
func New(h *host.Host, entry auditcli.Entry, peers Peers) *Auditor {
	a := &Auditor{host: h, tools: audittool.New(h), lead: entry.Lead, peers: peers, noInit: entry.Stores == "skip", now: time.Now}
	a.request = a.curl
	a.ctx, a.stop = signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	return a
}

// Close removes what the run wrote for itself, and gives the exit status: a
// run that a signal ended has none of its own.
func (a *Auditor) Close(code int) int {
	if a.ctx.Err() != nil {
		code = 130
	}
	a.stop()
	if a.scratch != "" {
		os.RemoveAll(a.scratch)
	}
	return code
}

// file is a path for one temporary file of the run. A command that needs none
// makes no directory.
func (a *Auditor) file(name string) (string, error) {
	if a.scratch == "" {
		dir, err := a.host.MkdirTemp("safe-audit.*")
		if err != nil {
			return "", err
		}
		a.scratch = dir
	}
	return a.scratch + "/" + name, nil
}

func (a *Auditor) runStore(name string) string { return a.host.Roots.Config + "/run/" + name }
func (a *Auditor) dataDir() string             { return a.host.Roots.Data + "/audit" }

func missingCurl(err error) bool {
	var missing *host.MissingTool
	return errors.As(err, &missing)
}

// post sends a JSON body with curl and gives the answer. curl says itself on
// stderr why a request failed.
func (a *Auditor) post(url string, seconds int, body any) ([]byte, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	argument := string(data)
	if a.bodyInFile || len(data) > 64<<10 {
		// An argument has a limit, and other users can read it.
		file, err := a.file("request.json")
		if err == nil {
			err = os.WriteFile(file, data, 0o600)
		}
		if err != nil {
			return nil, err
		}
		argument = "@" + file
	}
	return a.get(url, seconds, "-H", "content-type: application/json", "-d", argument)
}

// get fetches a public address. more are arguments of curl after the address.
func (a *Auditor) get(url string, seconds int, more ...string) ([]byte, error) {
	return a.getSaying(a.host.Stderr, url, seconds, more...)
}

// getSaying is get, with what curl says of a failure given to stderr.
func (a *Auditor) getSaying(stderr io.Writer, url string, seconds int, more ...string) ([]byte, error) {
	return a.request(stderr, append([]string{"-fsS", "--max-time", strconv.Itoa(seconds), url}, more...)...)
}

// download fetches a registry document in silence: the caller says what a
// missing one means.
func (a *Auditor) download(args ...string) ([]byte, error) { return a.request(nil, args...) }

// urlMayCarryCredential reports whether address has userinfo in its authority
// or carries a query string or fragment. An "@" in the path (such as an npm
// scoped package) is not userinfo.
func urlMayCarryCredential(address string) bool {
	if strings.ContainsAny(address, "?#") {
		return true
	}
	if _, rest, ok := strings.Cut(address, "://"); ok {
		authority, _, _ := strings.Cut(rest, "/")
		return strings.Contains(authority, "@")
	}
	return strings.Contains(address, "@")
}

// downloadURL fetches address in silence. When address may carry a credential
// (userinfo, query, or fragment), it passes the URL via a private 0600 curl
// config file so credentials never appear in process arguments.
func (a *Auditor) downloadURL(address string, args ...string) ([]byte, error) {
	if !urlMayCarryCredential(address) {
		return a.download(append(args, address)...)
	}
	if strings.ContainsAny(address, "\r\n\x00") {
		return nil, errors.New("address contains a control character")
	}
	if a.scratch == "" {
		dir, err := a.host.MkdirTemp("safe-audit.*")
		if err != nil {
			return nil, err
		}
		a.scratch = dir
	}
	f, err := os.CreateTemp(a.scratch, "curl-url-*")
	if err != nil {
		return nil, err
	}
	path := f.Name()
	defer os.Remove(path)
	escaped := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(address)
	_, err = f.WriteString(`url = "` + escaped + "\"\n")
	if err = errors.Join(err, f.Close()); err != nil {
		return nil, err
	}
	return a.download(append(args, "-K", path)...)
}

// curl runs one request and gives what the server answered.
func (a *Auditor) curl(stderr io.Writer, args ...string) ([]byte, error) {
	if a.publicObservation {
		args = append([]string{"-q", "--proto", "=https", "--max-filesize", strconv.Itoa(maxSasResponse)}, args...)
	}
	cmd := a.host.Command(a.ctx, "curl", args...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, stderr
	if a.publicObservation {
		cmd.Stdout = sasOutput{&out}
	}
	err := cmd.Run()
	return out.Bytes(), err
}

// runLimited runs a command of a tool safe does not own. When its context
// ends, the tool and all it started get a signal to end, and two seconds later
// no choice.
func runLimited(cmd *exec.Cmd) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }
	cmd.WaitDelay = 2 * time.Second
	err := cmd.Run()
	if cmd.Process != nil {
		syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	return err
}

func (a *Auditor) kev() (*kev.Catalog, string) {
	if !a.kevLoaded {
		a.kevLoaded = true
		store := kev.Store{Dir: a.dataDir() + "/ioc/catalogs"}
		if !a.noInit {
			store.Refresh(a.now(), func() ([]byte, error) {
				return a.download("-fsS", "--connect-timeout", "4", "--max-time", "8", kev.URL())
			})
		}
		a.catalog, a.kevNote = store.Read(a.now())
	}
	return a.catalog, a.kevNote
}
