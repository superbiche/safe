//go:build linux

package lane

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/superbiche/safe/internal/host"
)

// Committed is what the head commit of the project's git work tree says about
// one file.
type Committed struct {
	Raw []byte
	// Found: the file is in the commit.
	Found bool
	// Repository: the project is in a git work tree.
	Repository bool
}

// repository is a git repository pinned by its first answer, so that no later
// question can be put to another one.
type repository struct {
	host      *host.Host
	project   string
	where     []string
	prefix    string
	hashBytes int
}

var objectID = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

// ReadCommitted reads a file of the project from the head commit. An error
// means that the state is unknown, which is never the same as an absent file.
//
// The commit is resolved once and everything is read from it. git runs without
// replacement objects, without fetching what a partial clone lacks and without
// the caller's GIT_* variables.
func ReadCommitted(h *host.Host, project, name string) (Committed, error) {
	top := repositoryAbove(project)
	if top == "" {
		return Committed{}, nil
	}
	repo, err := openRepository(h, project, top)
	if err != nil {
		return Committed{Repository: true}, err
	}
	raw, found, err := repo.read(name)
	return Committed{Raw: raw, Found: found, Repository: true}, err
}

// CommittedLink is where a symbolic link of the head commit leads, and found
// false when the commit has none under that name.
func CommittedLink(h *host.Host, project, name string) (to string, found bool) {
	top := repositoryAbove(project)
	if top == "" {
		return "", false
	}
	repo, err := openRepository(h, project, top)
	if err != nil {
		return "", false
	}
	mode, id, err := repo.entry(name)
	if err != nil || mode != "120000" {
		return "", false
	}
	raw, err := repo.blob(name, id)
	return string(raw), err == nil
}

// repositoryAbove finds the directory whose .git git would use. A damaged one
// counts: git must then fail on it, not pass on to a repository above.
func repositoryAbove(dir string) string {
	for {
		git := dir + "/.git"
		if info, err := os.Lstat(git); err == nil {
			if !info.IsDir() || Exists(git+"/HEAD") || Exists(git+"/objects") || Exists(git+"/refs") {
				return dir
			}
		}
		if dir == "/" || dir == "." {
			return ""
		}
		dir = filepath.Dir(dir)
	}
}

func openRepository(h *host.Host, project, top string) (*repository, error) {
	r := &repository{host: h, project: project}
	// The version number says nothing about a patched git, so the options
	// themselves are tried, on a question that reads no repository.
	if _, err := r.git(nil, "version"); err != nil {
		version, err := h.Command(context.Background(), "git", "--version").Output()
		if err != nil {
			version = []byte("no git")
		}
		return nil, fmt.Errorf("this git (%s) cannot be bound to local-only reads: it does not support disabling lazy fetches (git 2.45.0 or newer is required)", bytes.TrimSpace(version))
	}
	// One question, so that its answers are about one repository.
	out, err := r.git(nil, "rev-parse", "--absolute-git-dir", "--show-toplevel", "--show-prefix", "--show-object-format")
	answers := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if err != nil || len(answers) != 4 {
		return nil, errors.New("the git repository cannot be probed (or its answer is not four lines)")
	}
	switch answers[3] {
	case "sha1":
		r.hashBytes = 20
	case "sha256":
		r.hashBytes = 32
	default:
		return nil, errors.New("an object format this lane does not know")
	}
	if !filepath.IsAbs(answers[0]) || !filepath.IsAbs(answers[1]) {
		return nil, errors.New("the repository's location cannot be pinned")
	}
	if selected := Physical(answers[1]); selected == "" || selected != Physical(top) {
		return nil, fmt.Errorf("git selected another repository (%s) than the one at %s, which cannot be used", answers[1], top)
	}
	r.where = []string{"--git-dir=" + answers[0], "--work-tree=" + answers[1]}
	r.prefix = strings.TrimSuffix(answers[2], "/")
	return r, nil
}

func (r *repository) git(stdin []byte, args ...string) ([]byte, error) {
	words := append([]string{"--no-replace-objects", "--no-lazy-fetch", "--literal-pathspecs", "-C", r.project}, r.where...)
	cmd := r.host.Command(context.Background(), "git", append(words, args...)...)
	cmd.Env = append(cmd.Env, "GIT_NO_REPLACE_OBJECTS=1", "GIT_NO_LAZY_FETCH=1", "GIT_LITERAL_PATHSPECS=1", "GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0")
	cmd.Stdin = bytes.NewReader(stdin)
	return cmd.Output()
}

// head is the head commit, empty on a branch without commits.
func (r *repository) head() (string, error) {
	out, err := r.git(nil, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
	if err == nil {
		commit := strings.TrimSpace(string(out))
		if !objectID.MatchString(commit) {
			return "", errors.New("HEAD does not name a commit")
		}
		return commit, nil
	}
	ref, err := r.git(nil, "symbolic-ref", "-q", "HEAD")
	if err != nil {
		return "", errors.New("HEAD does not name a commit")
	}
	_, err = r.git(nil, "show-ref", "--exists", strings.TrimSpace(string(ref)))
	var exit *exec.ExitError
	switch {
	case err == nil:
		return "", errors.New("HEAD names a commit that is missing or corrupt")
	case errors.As(err, &exit) && exit.ExitCode() == 2:
		return "", nil
	}
	return "", errors.New("the reference HEAD names cannot be looked up")
}

// projectTree is the tree of the project's directory in a commit, empty when
// the commit does not hold the directory.
func (r *repository) projectTree(commit string) (string, error) {
	unreadable := errors.New("the head commit's tree cannot be read")
	if r.prefix == "" {
		out, err := r.git(nil, "rev-parse", "--verify", "--quiet", commit+"^{tree}")
		if err != nil {
			return "", unreadable
		}
		return strings.TrimSpace(string(out)), nil
	}
	out, err := r.git(nil, "ls-tree", "--full-tree", "-z", commit, "--", r.prefix)
	if err != nil {
		return "", unreadable
	}
	if len(out) == 0 {
		return "", nil
	}
	entry, rest, _ := strings.Cut(string(out), "\x00")
	what, path, _ := strings.Cut(entry, "\t")
	if rest != "" || path != r.prefix {
		return "", errors.New("the head commit's tree did not answer with exactly the project's directory")
	}
	fields := strings.Fields(what)
	if len(fields) != 3 || fields[1] != "tree" || !objectID.MatchString(fields[2]) {
		return "", errors.New("the project's directory is not a directory in the head commit")
	}
	return fields[2], nil
}

func (r *repository) read(name string) (raw []byte, found bool, err error) {
	mode, at, err := r.entry(name)
	if err != nil || at == "" {
		return nil, false, err
	}
	if mode != "100644" && mode != "100664" && mode != "100755" {
		return nil, false, fmt.Errorf("%s is not a regular file in the head commit (raw mode %s)", name, mode)
	}
	raw, err = r.blob(name, at)
	return raw, err == nil, err
}

// entry is what the head commit has under a name, with an empty id for nothing.
func (r *repository) entry(name string) (mode, id string, err error) {
	commit, err := r.head()
	if err != nil || commit == "" {
		return "", "", err
	}
	at, err := r.projectTree(commit)
	if err != nil || at == "" {
		return "", "", err
	}
	segments := strings.Split(name, "/")
	for i, segment := range segments {
		if segment == "" || segment == "." || segment == ".." {
			return "", "", errors.New("invalid path segment in " + name)
		}
		tree, err := r.git(nil, "cat-file", "tree", at)
		if err != nil {
			return "", "", errors.New("the head commit's tree object is missing or corrupt")
		}
		// git shows a mode as it should be; the tree holds it as it is.
		if mode, id, err = TreeEntry(tree, r.hashBytes, segment); err != nil {
			return "", "", errors.New("the head commit's tree is malformed")
		}
		if id == "" {
			return "", "", nil
		}
		if i < len(segments)-1 && mode != "40000" && mode != "040000" {
			return "", "", fmt.Errorf("%s in %s is not a directory in the head commit (raw mode %s)", segment, name, mode)
		}
		at = id
	}
	return mode, id, nil
}

func (r *repository) blob(name, id string) ([]byte, error) {
	raw, err := r.git(nil, "cat-file", "blob", id)
	if err != nil {
		return nil, fmt.Errorf("the committed %s's object is missing or corrupt", name)
	}
	if found, err := r.git(raw, "hash-object", "-t", "blob", "--stdin"); err != nil || strings.TrimSpace(string(found)) != id {
		return nil, fmt.Errorf("the committed %s's object does not match its name", name)
	}
	return raw, nil
}

// TreeEntry reads one raw git tree object and returns the mode and the object
// of the entry of that exact name; id is empty when there is none. Every entry
// is checked, the ones after the name included: a tree that is malformed
// anywhere, or names an entry twice, is no answer.
func TreeEntry(raw []byte, hashBytes int, name string) (mode, id string, err error) {
	malformed := func(why string) (string, string, error) {
		return "", "", errors.New("malformed tree (" + why + ")")
	}
	for len(raw) > 0 {
		space := bytes.IndexByte(raw, ' ')
		if space < 5 || space > 6 {
			return malformed("a mode of the wrong length")
		}
		entryMode := string(raw[:space])
		if strings.Trim(entryMode, "01234567") != "" {
			return malformed("a mode that is not octal")
		}
		raw = raw[space+1:]
		nul := bytes.IndexByte(raw, 0)
		if nul <= 0 || len(raw) < nul+1+hashBytes {
			return malformed("an entry cut short")
		}
		entry := string(raw[:nul])
		if strings.Contains(entry, "/") {
			return malformed("a name with a slash")
		}
		entryID := fmt.Sprintf("%x", raw[nul+1:nul+1+hashBytes])
		raw = raw[nul+1+hashBytes:]
		if entry == name {
			if id != "" {
				return malformed("the entry is named twice")
			}
			mode, id = entryMode, entryID
		}
	}
	return mode, id, nil
}
