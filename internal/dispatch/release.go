package dispatch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/superbiche/safe/internal/gpgstatus"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/releasestate"
	"github.com/superbiche/safe/internal/releasetag"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runconfig"
)

const followUsage = "usage: safe release follow [--dry-run] [--checkout <dir>]"

// follower is one pass of "safe release follow": it installs the newest
// release of the operator's checkout, when its tag carries the signature of a
// key they pinned and it descends from the installed release.
//
// The checkout and its remote are not trusted. What is installed is the
// archive of the commit the signed tag names, compared with that commit's
// tree, and each git command runs without the configuration of the system and
// of the user, without replacement objects, and without the programs that the
// configuration of the checkout can name (see quiet).
type follower struct {
	h         *host.Host
	ctx       context.Context
	dry       bool
	checkout  string
	flags     []string // of the last install, which the next one repeats
	candidate string   // the tag, as soon as there is one
	staging   string
	programs  []string // configuration that turns off what the checkout's own names
}

// Follow is "safe release follow".
func Follow(h *host.Host, args []string) int {
	f := &follower{h: h}
	explicit := ""
	for ; len(args) > 0; args = args[1:] {
		switch args[0] {
		case "--dry-run":
			f.dry = true
		case "--checkout":
			if len(args) < 2 || args[1] == "" {
				return fail(h, "release follow: --checkout requires a directory")
			}
			explicit, args = args[1], args[1:]
		case "-h", "--help":
			fmt.Fprintln(h.Stdout, followUsage)
			return 0
		default:
			return fail(h, followUsage)
		}
	}
	ctx, stop := host.Stoppable()
	defer stop()
	f.ctx = ctx
	line, err := f.pass(explicit)
	if err != nil {
		return f.refuse(err)
	}
	fmt.Fprintln(h.Stdout, "safe: release follow: "+line)
	return 0
}

// pass returns what it did, in one line. An error is the reason of a refusal.
func (f *follower) pass(explicit string) (string, error) {
	h := f.h
	// The release is installed into the roots of the record this program read,
	// and the program in that directory is the one asked afterwards.
	if h.Roots.Source != "record" {
		return "", errors.New("this dispatcher is a development checkout's, not an installation: release follow updates an installed gate")
	}
	for _, name := range []string{"git", "gpg", "tar", "bash"} {
		if _, err := host.Tool(name); err != nil {
			return "", errors.New(host.Remedy(name))
		}
	}
	if err := f.readRecord(explicit); err != nil {
		return "", err
	}
	origin, err := f.checkCheckout()
	if err != nil {
		return "", err
	}
	if !f.dry {
		unlock, err := lockPass(h.Roots.Data + "/run")
		if err != nil {
			return "", err
		}
		defer unlock()
	}
	installed, err := f.commit("refs/tags/v" + h.Version)
	if err != nil {
		return "", fmt.Errorf("installed version tag v%s is missing or does not name a commit", h.Version)
	}
	if err := f.fetch(origin); err != nil {
		return "", err
	}
	refs, err := f.git(f.checkout, "for-each-ref", "--format=%(refname:strip=2)", "refs/tags").Output()
	newest, ok := releasetag.Newest(h.Version, string(refs))
	if err != nil || !ok {
		return "", errors.New("cannot enumerate release tags in the checkout")
	}
	if newest == "" {
		if !f.dry {
			f.writeStatus("nothing-newer")
		}
		return "nothing newer than " + h.Version, nil
	}
	f.candidate = newest
	if f.staging, err = h.MkdirTemp("safe-release-follow."); err != nil {
		return "", errors.New("cannot allocate private release staging")
	}
	defer os.RemoveAll(f.staging)

	release, err := f.verify(installed)
	if err != nil {
		return "", err
	}
	if f.dry {
		return fmt.Sprintf("candidate=%s signer=%s would-install", newest, release.signer), nil
	}
	if err := f.install(release); err != nil {
		return "", err
	}
	f.advance(release.commit)
	event := fmt.Sprintf("RELEASE_FOLLOWED from=%s to=%s signer=%s tag_object=%s", h.Version, newest[1:], release.signer, release.tag)
	if err := logFollow(h, event); err != nil {
		return "", errors.New("install succeeded but the release-follow audit event could not be written")
	}
	f.writeStatus("installed")
	return fmt.Sprintf("installed %s signer=%s", newest, release.signer), nil
}

// readRecord reads the checkout and the flags the installer wrote. A checkout
// the operator names replaces the recorded one.
func (f *follower) readRecord(explicit string) error {
	const repair = "; repair it with ./install.sh --all"
	if explicit != "" {
		path, err := filepath.EvalSymlinks(explicit)
		if err == nil {
			path, err = filepath.Abs(path)
		}
		if err != nil || !isDir(path) {
			return errors.New("explicit checkout does not exist: " + explicit)
		}
		f.checkout = path
	}
	raw, err := readOwn(f.h.Roots.Config + "/release-follow.json")
	switch {
	case errors.Is(err, fs.ErrNotExist) && explicit == "":
		return errors.New("release-follow checkout record is missing")
	case errors.Is(err, fs.ErrNotExist):
		f.flags = []string{"--all"}
	case errors.Is(err, os.ErrInvalid):
		return errors.New("release-follow record is not a regular file" + repair)
	case err != nil:
		return errors.New("cannot read release-follow record")
	default:
		recorded, flags, err := releasestate.Record(string(raw), explicit != "")
		if err != nil {
			return errors.New("release-follow record is malformed, or names an unsupported installer option" + repair)
		}
		f.flags = flags
		if explicit == "" {
			f.checkout = recorded
		}
	}
	if !isDir(f.checkout) {
		return errors.New("checkout directory is missing: " + f.checkout)
	}
	return nil
}

// checkCheckout refuses a repository that can lie about its history, and
// returns the address it is fetched from.
func (f *follower) checkCheckout() (origin string, err error) {
	if inside, err := f.read("rev-parse", "--is-inside-work-tree"); err != nil || inside != "true" {
		return "", errors.New("recorded checkout is not a git worktree")
	}
	dir, err := f.read("rev-parse", "--absolute-git-dir")
	if err != nil || !isDir(dir) {
		return "", errors.New("checkout Git directory cannot be resolved")
	}
	// A linked worktree shares these with its main one.
	common, err := f.read("rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil || !isDir(common) {
		return "", errors.New("checkout Git directory cannot be resolved")
	}
	for _, dir := range []string{dir, common} {
		if _, err := os.Lstat(dir + "/info/grafts"); err == nil {
			return "", errors.New("checkout uses grafts; repair it with a fresh full clone")
		}
		if _, err := os.Lstat(dir + "/shallow"); err == nil {
			return "", errors.New("checkout is shallow and can change ancestry answers; repair it with a full clone")
		}
	}
	if f.programs, err = f.quiet(); err != nil {
		return "", errors.New("checkout configuration cannot be read")
	}
	origin, err = f.read("config", "--local", "--no-includes", "--get", "remote.origin.url")
	if err != nil {
		return "", errors.New("checkout has no existing origin remote")
	}
	if origin == "" || strings.ContainsAny(origin, "\r\n") {
		return "", errors.New("origin URL is invalid")
	}
	return origin, nil
}

func (f *follower) fetch(origin string) error {
	ctx, cancel := context.WithTimeout(f.ctx, 30*time.Second)
	defer cancel()
	cmd := f.gitIn(ctx, f.checkout, "fetch", "--tags", "--no-write-fetch-head", "--no-recurse-submodules", "--upload-pack=git-upload-pack", "--", origin, "refs/tags/*:refs/tags/*")
	// The transport is a child of git and can outlive it with the pipe open.
	cmd.WaitDelay = 2 * time.Second
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if cmd.Run() == nil {
		return nil
	}
	return errors.New(releasestate.FetchFailure(output.String(), origin, shellWord(f.checkout)))
}

// release is a candidate whose signature was verified.
type release struct{ tag, commit, signer string }

func (f *follower) verify(installed string) (release, error) {
	name := f.candidate
	tag, err := f.read("rev-parse", "--verify", "refs/tags/"+name)
	if err != nil {
		return release{}, fmt.Errorf("candidate tag %s cannot be resolved", name)
	}
	// From here on the object, not the name: the ref can move.
	commit, err := f.commit(tag)
	if err != nil {
		return release{}, fmt.Errorf("candidate tag %s does not resolve to a commit", name)
	}
	if f.git(f.checkout, "merge-base", "--is-ancestor", installed, commit).Run() != nil {
		return release{}, fmt.Errorf("candidate %s is not a descendant of installed v%s", name, f.h.Version)
	}
	raw, err := f.git(f.checkout, "cat-file", "tag", tag).Output()
	line := releasetag.SignatureLine(name, commit, string(raw))
	if err != nil || line == 0 {
		return release{}, fmt.Errorf("candidate tag %s is not a directly signed annotated commit tag", name)
	}
	lines := bytes.SplitAfter(raw, []byte("\n"))
	payload, signature := bytes.Join(lines[:line-1], nil), bytes.Join(lines[line-1:], nil)

	pinned, err := f.pinned()
	if err != nil {
		return release{}, errors.New("follow.signers is malformed; pin a primary fingerprint at a TTY")
	}
	if len(pinned) == 0 {
		return release{}, errors.New("no follow.signers are pinned; operator bootstrap: safe run host-allow follow-signer add <primary-fingerprint> at a TTY")
	}
	keyring := f.staging + "/keyring"
	if f.fillKeyring(keyring, pinned) != nil {
		return release{}, errors.New("none of the pinned signer keys is available in the local operator keyring")
	}
	signer := f.signer(keyring, payload, signature)
	if signer == "" || !slices.Contains(pinned, signer) {
		return release{}, errors.New("candidate tag signature is not a valid OpenPGP signature from a pinned, current primary")
	}
	return release{tag, commit, signer}, nil
}

// pinned are the keys the operator pinned at their terminal. They are read
// from the store of the record and from nowhere else.
func (f *follower) pinned() ([]string, error) {
	raw, err := readOwn(f.h.Roots.Config + "/run/config.json")
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, os.ErrInvalid) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return runconfig.FollowSigners(raw)
}

// fillKeyring copies the pinned keys, and only them, from the operator's
// keyring: another key of theirs verifies nothing here.
func (f *follower) fillKeyring(dir string, pinned []string) error {
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	key := f.staging + "/key.gpg"
	for _, fingerprint := range pinned {
		exported, err := f.gpg("--export", fingerprint).Output()
		if err != nil || len(exported) == 0 || os.WriteFile(key, exported, 0o600) != nil {
			continue
		}
		shown, err := f.gpg("--with-colons", "--show-keys", key).Output()
		if err != nil || !strings.EqualFold(gpgstatus.ExportedPrimary(string(shown)), fingerprint) {
			continue
		}
		if err := f.gpg("--homedir", dir, "--import", key).Run(); err != nil {
			return err
		}
	}
	return nil
}

func (f *follower) signer(keyring string, payload, signature []byte) string {
	text, detached := f.staging+"/tag.payload", f.staging+"/tag.signature"
	if os.WriteFile(text, payload, 0o600) != nil || os.WriteFile(detached, signature, 0o600) != nil {
		return ""
	}
	status, err := f.gpg("--homedir", keyring, "--no-auto-key-retrieve", "--auto-key-locate", "clear",
		"--status-fd", "1", "--verify", detached, text).Output()
	if err != nil {
		return ""
	}
	return strings.ToUpper(gpgstatus.VerifiedPrimary(string(status), true))
}

// install unpacks the verified commit, proves that the files are its tree, and
// runs the installer they carry.
func (f *follower) install(r release) error {
	h, version := f.h, f.candidate[1:]
	dir, err := h.MkdirTemp("safe-release-archive.")
	if err != nil {
		return errors.New("cannot allocate private archive staging")
	}
	defer os.RemoveAll(dir)
	if f.unpack(r.commit, dir) != nil {
		return errors.New("verified release archive could not be extracted")
	}
	if err := f.checkArchive(r.commit, dir, version); err != nil {
		return err
	}
	// Nothing the operator's own builds left behind goes into this one.
	args := append([]string{"--norc", "--noprofile", "-p", "install.sh"}, rootArguments(h.Roots)...)
	args = append(args, "--checkout", f.checkout, "--go-cache-dir", f.staging+"/go")
	cmd := h.Command(f.ctx, "bash", append(args, f.flags...)...)
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + h.Roots.Home, "PATH=" + host.SystemPath(), "TMPDIR=/tmp"}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = h.Stdin, h.Stdout, h.Stderr
	// The installer cleans up when it is asked to stop.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("verified release install.sh failed (exit %d)", host.ExitCode(err))
	}
	probe := exec.CommandContext(f.ctx, h.Dir+"/safe", "--version")
	probe.Env = []string{"HOME=" + h.Roots.Home, "PATH=" + host.SystemPath()}
	answer, err := probe.Output()
	if err != nil {
		return fmt.Errorf("post-install safe --version probe failed (exit %d)", host.ExitCode(err))
	}
	line, _, _ := strings.Cut(string(answer), "\n")
	if now := strings.TrimPrefix(line, "safe "); now != version {
		return fmt.Errorf("post-install safe --version is %s, expected %s", now, version)
	}
	return nil
}

func (f *follower) unpack(commit, dir string) error {
	archive := f.git(f.checkout, "archive", "--format=tar", commit)
	tar := f.h.Command(f.ctx, "tar", "-xf", "-", "-C", dir)
	pipe, err := archive.StdoutPipe()
	if err != nil {
		return err
	}
	tar.Stdin = pipe
	if err := tar.Start(); err != nil {
		return err
	}
	if err := archive.Start(); err != nil {
		pipe.Close()
		tar.Wait()
		return err
	}
	unpacked := tar.Wait()
	// tar can end first. git then stops on the closed pipe instead of waiting.
	pipe.Close()
	return errors.Join(archive.Wait(), unpacked)
}

// checkArchive compares the files with the commit. An attribute of the
// checkout, or of the release, can drop or rewrite a file of an archive.
func (f *follower) checkArchive(commit, dir, version string) error {
	raw, err := readOwn(dir + "/VERSION")
	if err != nil {
		return errors.New("verified archive has no readable VERSION")
	}
	tree := errors.New("cannot enumerate verified release tree")
	names, err := f.git(f.checkout, "ls-tree", "-r", "-z", "--name-only", commit).Output()
	if err != nil || !bytes.HasSuffix(names, []byte{0}) {
		return tree
	}
	switch releasestate.Archive(version, string(raw), strings.Split(strings.TrimSuffix(string(names), "\x00"), "\x00")) {
	case "ok":
	case "version":
		return fmt.Errorf("verified archive VERSION does not match v%s", version)
	case "attributes":
		return errors.New("verified release contains .gitattributes; archive tree equality is fail-closed for signed attributes")
	default:
		return tree
	}
	signed, err := f.read("rev-parse", "--verify", commit+"^{tree}")
	if err != nil {
		return errors.New("verified release tree cannot be resolved")
	}
	for _, args := range [][]string{
		{"init", "--quiet"}, {"config", "--local", "core.attributesFile", "/dev/null"}, {"config", "--local", "core.hooksPath", "/dev/null"}, {"add", "-Af", "."},
	} {
		if f.git(dir, args...).Run() != nil {
			return errors.New("verified archive tree check could not " + args[0] + " its repository")
		}
	}
	extracted, err := f.git(dir, "write-tree").Output()
	if err != nil {
		return errors.New("verified archive tree check could not write a tree")
	}
	if strings.TrimSpace(string(extracted)) != signed {
		return errors.New("verified archive tree differs from the signed commit tree")
	}
	return nil
}

// advance moves the default branch of a clean checkout to the release, so that
// the operator's next build starts from it. It loses no commit of theirs, and
// a reason not to is a warning: the release is installed.
func (f *follower) advance(commit string) {
	warn := func(text string) { f.h.Errorf("safe: release follow: WARN %s", text) }
	if changes, err := f.read("status", "--porcelain", "--untracked-files=all", "--ignore-submodules=all"); err != nil || changes != "" {
		warn("checkout is dirty; default branch was not advanced")
		return
	}
	const remote = "refs/remotes/origin/"
	ref, err := f.read("symbolic-ref", "--quiet", remote+"HEAD")
	if err != nil {
		warn("origin/HEAD is unavailable; checkout was not advanced")
		return
	}
	name, ok := strings.CutPrefix(ref, remote)
	if !ok || strings.Contains(name, "/") {
		warn("origin/HEAD is invalid; checkout was not advanced")
		return
	}
	branch := "refs/heads/" + name
	old, err := f.read("rev-parse", "--verify", branch)
	if err != nil {
		warn("local default branch is missing; checkout was not advanced")
		return
	}
	if f.git(f.checkout, "merge-base", "--is-ancestor", commit, old).Run() == nil {
		return
	}
	if f.git(f.checkout, "merge-base", "--is-ancestor", old, commit).Run() != nil {
		warn("default branch has local commits or ancestry could not be verified; checkout was not advanced")
		return
	}
	var move *exec.Cmd
	if head, _ := f.read("symbolic-ref", "--quiet", "HEAD"); head == branch {
		// Checked out here: the index and the files move with the branch.
		move = f.git(f.checkout, "reset", "--quiet", "--keep", commit)
		move.Env = append(move.Env, "GIT_REFLOG_ACTION=safe release follow")
	} else {
		trees, _ := f.read("worktree", "list", "--porcelain")
		if slices.Contains(strings.Split(trees, "\n"), "branch "+branch) {
			warn("default branch is checked out in another worktree; checkout was not advanced")
			return
		}
		move = f.git(f.checkout, "update-ref", "-m", "safe release follow", branch, commit, old)
	}
	move.Stderr = f.h.Stderr
	if move.Run() != nil {
		warn("default branch could not be advanced; checkout was not advanced")
	}
}

func (f *follower) refuse(reason error) int {
	line := oneField(reason.Error())
	if !f.dry {
		logFollow(f.h, "RELEASE_FOLLOW_REFUSED reason="+line)
		f.writeStatus("refused")
	}
	f.h.Errorf("safe: release follow refused — %s", line)
	where, roots := "<checkout>", ""
	if f.checkout != "" {
		where = shellWord(f.checkout)
	}
	// Without its roots as arguments the installer would use the defaults.
	if home := host.PasswdHome(); f.h.Roots.Source == "record" && (home == "" || len(f.h.Roots.Differing(home)) > 0) {
		for _, word := range rootArguments(f.h.Roots) {
			roots += " " + shellWord(word)
		}
	}
	f.h.Errorf("operator override: (cd %s && git pull --ff-only && ./install.sh --all%s)", where, roots)
	return 1
}

// writeStatus records the pass for status and doctor.
func (f *follower) writeStatus(verdict string) {
	path := f.h.Roots.Config + "/release-follow-status.json"
	err := func() error {
		if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
			return os.ErrInvalid
		}
		body, err := releasestate.Compose(time.Now().UTC().Format("2006-01-02T15:04:05Z"), f.h.Version, f.candidate, verdict)
		if err != nil {
			return err
		}
		return writePrivate(path, append(body, '\n'))
	}()
	if err != nil {
		f.h.Errorf("safe: release follow: WARN last-pass status could not be written")
	}
}

func (f *follower) git(dir string, args ...string) *exec.Cmd { return f.gitIn(f.ctx, dir, args...) }

func (f *follower) gitIn(ctx context.Context, dir string, args ...string) *exec.Cmd {
	cmd := f.h.Command(ctx, "git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(f.toolEnv(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_OPTIONAL_LOCKS=0", "GIT_NO_REPLACE_OBJECTS=1", "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=", "SSH_ASKPASS=",
		"GIT_SSH_COMMAND=ssh", "GIT_ALLOW_PROTOCOL=file:http:https:ssh")
	settings := append(slices.Clone(noPrograms), f.programs...)
	for i, setting := range settings {
		key, value, _ := strings.Cut(setting, "\x00")
		cmd.Env = append(cmd.Env, fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", i, key), fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", i, value))
	}
	cmd.Env = append(cmd.Env, fmt.Sprintf("GIT_CONFIG_COUNT=%d", len(settings)))
	return cmd
}

// noPrograms are the settings with a fixed name that make git start a program,
// each with the value that starts none, separated by a NUL.
var noPrograms = []string{
	"core.hooksPath\x00/dev/null", "core.fsmonitor\x00false", "core.alternateRefsCommand\x00true", "credential.helper\x00",
	"gc.auto\x000", "maintenance.auto\x00false", "submodule.recurse\x00false",
}

// quiet finds the settings of the checkout that name a program under a name of
// its own choice, a filter or a hook, and gives what turns each of them off.
func (f *follower) quiet() ([]string, error) {
	raw, err := f.git(f.checkout, "config", "--null", "--name-only", "--list").Output()
	if err != nil {
		return nil, err
	}
	var off []string
	for key := range strings.SplitSeq(string(raw), "\x00") {
		end := strings.LastIndexByte(key, '.')
		switch {
		case strings.HasPrefix(key, "filter.") && end > len("filter"):
			off = append(off, key[:end]+".clean\x00", key[:end]+".smudge\x00", key[:end]+".process\x00", key[:end]+".required\x00false")
		case strings.HasPrefix(key, "hook.") && end > len("hook"):
			off = append(off, key[:end]+".enabled\x00false")
		}
	}
	slices.Sort(off)
	return slices.Compact(off), nil
}

// read is one line git prints of the checkout.
func (f *follower) read(args ...string) (string, error) {
	raw, err := f.git(f.checkout, args...).Output()
	return strings.TrimRight(string(raw), "\n"), err
}

func (f *follower) commit(name string) (string, error) {
	return f.read("rev-parse", "--verify", name+"^{commit}")
}

func (f *follower) gpg(args ...string) *exec.Cmd {
	cmd := f.h.Command(f.ctx, "gpg", append([]string{"--no-options", "--batch"}, args...)...)
	cmd.Env = append(f.toolEnv(), "GNUPGHOME="+f.h.Roots.Home+"/.gnupg")
	return cmd
}

func (f *follower) toolEnv() []string { return append(f.h.ToolEnv(), "HOME="+f.h.Roots.Home) }

// lockPass keeps two passes from installing at the same time.
func lockPass(dir string) (unlock func(), err error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, errors.New("cannot create the release-follow lock")
	}
	file, err := os.OpenFile(dir+"/release-follow.lock", os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		return nil, errors.New("cannot create the release-follow lock")
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
			return func() { file.Close() }, nil
		}
		if time.Now().After(deadline) {
			file.Close()
			return nil, errors.New("another pass is running (lock timeout after 10s)")
		}
	}
}

func logFollow(h *host.Host, event string) error {
	dir := h.Roots.Data + "/run"
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	file, err := os.OpenFile(dir+"/audit.log", os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(file, "%s | release-follow | %s\n", time.Now().Format("2006-01-02T15:04:05-07:00"), oneField(event))
	return errors.Join(err, file.Close())
}

// oneField keeps a text inside its field of the audit log.
func oneField(text string) string {
	return strings.NewReplacer("\r", " ", "\n", " ", "|", " ").Replace(text)
}

func rootArguments(r roots.Roots) []string {
	return []string{"--home-dir", r.Home, "--bin-dir", r.Bin, "--config-dir", r.Config, "--data-dir", r.Data,
		"--completions-dir", r.Completions, "--cache-dir", r.Cache, "--zshrc", r.Zshrc}
}

var plainWord = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)

// shellWord quotes a word so that a line safe prints can be pasted.
func shellWord(word string) string {
	if plainWord.MatchString(word) {
		return word
	}
	return "'" + strings.ReplaceAll(word, "'", `'\''`) + "'"
}

// writePrivate replaces a file of the operator's, whole or not at all.
func writePrivate(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, filepath.Base(path)+".")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(data)
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}
