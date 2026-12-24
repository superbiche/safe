//go:build linux

package lane

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"syscall"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/privtrust"
)

// Judged is what lets a build start at once: one small file for each lockfile
// that was judged clear on complete evidence, named by its content. go build
// and cargo test fetch what is missing on their own and run hundreds of times
// a day, so nothing here asks a service or starts a program.
//
// A record says that this content was judged in this project. The content alone
// is a second record: another checkout of the repository may take it, once it
// has the same content committed. The operator's blocklist and private registries
// are part of the name, so a change of either has every lockfile judged again.
//
// Like the recorded baselines, the records are not defended against another
// program of the same user.
type Judged struct{ dir, scope string }

const (
	judgedDir = "judged"
	// judgedKeep bounds the records, a few kilobytes each.
	judgedKeep = 2000
)

// JudgedStore opens the records of an ecosystem. It writes nothing.
func JudgedStore(g *gate.Gate, ecosystem string) (Judged, error) {
	storage, err := NewStorage(g.Host.Roots.Data)
	if err != nil {
		return Judged{}, err
	}
	blocked, err := os.ReadFile(g.Store("blocked.json"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return Judged{}, err
	}
	private, err := privtrust.LoadStrict(privtrust.StoresForConfigRoot(g.Host.Roots.Config))
	if err != nil {
		return Judged{}, err
	}
	rules, err := json.Marshal(private.Registries(ecosystem))
	if err != nil {
		return Judged{}, err
	}
	return Judged{storage.Dir(judgedDir), "1\n" + ecosystem + "\n" + Digest(blocked) + "\n" + Digest(rules)}, nil
}

func (j Judged) file(content []byte, project string) string {
	sum := sha256.New()
	fmt.Fprintf(sum, "%s\n%s\n%q", j.scope, Digest(content), project)
	return j.dir + "/" + hex.EncodeToString(sum.Sum(nil))
}

// Find gives what the record of a content notes, one item for each package
// that was on this machine. project is empty for the record of the content
// alone.
func (j Judged) Find(content []byte, project string) (notes []string, found bool) {
	name := j.file(content, project)
	info, err := os.Lstat(name)
	if err != nil {
		return nil, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Getuid() || info.Mode() != 0o600 {
		return nil, false
	}
	raw, err := ReadFile(name)
	text, whole := strings.CutSuffix(string(raw), "end\n")
	if err != nil || !whole {
		return nil, false
	}
	return strings.Split(strings.TrimSuffix(text, "\n"), "\n"), true
}

// Keep writes both records of a content. A failure costs a judgement later.
func (j Judged) Keep(content []byte, project string, notes []string) error {
	if err := makePrivate(j.dir); err != nil {
		return err
	}
	text := strings.Join(notes, "\n") + "\nend\n"
	for _, name := range []string{j.file(content, project), j.file(content, "")} {
		file, err := os.CreateTemp(j.dir, ".new-")
		if err != nil {
			return err
		}
		_, err = file.WriteString(text)
		if err = errors.Join(err, file.Close()); err == nil {
			err = os.Rename(file.Name(), name)
		}
		if err != nil {
			os.Remove(file.Name())
			return err
		}
	}
	j.prune()
	return nil
}

func (j Judged) prune() {
	entries, err := os.ReadDir(j.dir)
	if err != nil || len(entries) <= judgedKeep {
		return
	}
	type record struct {
		name string
		at   int64
	}
	var all []record
	for _, entry := range entries {
		if info, err := entry.Info(); err == nil {
			all = append(all, record{entry.Name(), info.ModTime().UnixNano()})
		}
	}
	slices.SortFunc(all, func(a, b record) int { return cmp.Compare(a.at, b.at) })
	for _, old := range all[:len(all)-judgedKeep*3/4] {
		os.Remove(j.dir + "/" + old.name)
	}
}
