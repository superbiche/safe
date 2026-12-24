//go:build linux

package yarn

import (
	"crypto/sha512"
	"encoding/hex"
	"io"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/superbiche/safe/internal/lane"
)

// Yarn names an archive of its cache by package and version, so two artifacts
// of one version (two registries, or a version that was published again) have
// one place. Yarn then refuses the archive that is there for the other one, and
// goes on refusing it until somebody empties the cache. Nobody can empty this
// one by a command, so the lane does it.

var (
	archiveOfVersion = regexp.MustCompile(`\A[0-9a-f]{10}\z`)
	archiveOfPatch   = regexp.MustCompile(`\A[0-9a-f]+-[0-9a-f]{10}\z`)
)

// archives returns the start of the name of an entry's archive, and the form of
// what comes between it and the key of the cache.
func (e *entry) archives() (start string, rest *regexp.Regexp) {
	slug := strings.Replace(e.name, "/", "-", 1)
	switch {
	case strings.HasPrefix(e.reference, "npm:"):
		return slug + "-npm-" + e.version + "-", archiveOfVersion
	case strings.HasPrefix(e.reference, "patch:"):
		return slug + "-patch-", archiveOfPatch
	}
	return "", nil
}

// dropOthers removes from the lane's cache the archives that stand where one of
// the judged lockfile belongs, and reports whether there were any.
func (c *command) dropOthers(r *lane.Run) bool {
	cache := r.Storage.Dir("yarn") + "/cache"
	found, err := os.ReadDir(cache)
	if err != nil {
		return false
	}
	names := make([]string, 0, len(found))
	for _, file := range found {
		if file.Type().IsRegular() {
			names = append(names, file.Name())
		}
	}
	var dropped atomic.Bool
	var all sync.WaitGroup
	slots := make(chan struct{}, 8)
	for _, e := range c.plan.lock.entries {
		key, sum, whole := strings.Cut(e.checksum, "/")
		start, rest := e.archives()
		if !whole || start == "" {
			continue
		}
		slots <- struct{}{}
		all.Go(func() {
			defer func() { <-slots }()
			var others []string
			for _, name := range names {
				middle, begins := strings.CutPrefix(name, start)
				middle, ends := strings.CutSuffix(middle, "-"+key+".zip")
				if !begins || !ends || !rest.MatchString(middle) {
					continue
				}
				if sumOf(cache+"/"+name) == sum {
					return
				}
				others = append(others, name)
			}
			for _, name := range others {
				if os.Remove(cache+"/"+name) == nil {
					dropped.Store(true)
				}
			}
		})
	}
	all.Wait()
	return dropped.Load()
}

func sumOf(path string) string {
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	sum := sha512.New()
	if _, err := io.Copy(sum, file); err != nil {
		return ""
	}
	return hex.EncodeToString(sum.Sum(nil))
}
