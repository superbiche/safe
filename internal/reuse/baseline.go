package reuse

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

// A manifest has one line per file and per link of what a copy carries:
//
//	<sha256>  ./<path>
//	link <where it leads>  ./<path>
//
// sorted by what follows the first word. The first reuse from a checkout
// records it, and later ones are compared with it.
type manifest struct {
	lines []string
}

func (m manifest) sum() string { return digest(m.text()) }

func (m manifest) text() []byte { return []byte(strings.Join(m.lines, "\n") + "\n") }

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// readManifest reads the items below base, without what is in the caches. It
// fails when one file cannot be read: a part of a tree is no baseline.
func readManifest(base string, items, caches []string) (manifest, error) {
	if len(items) == 0 {
		return manifest{}, os.ErrInvalid
	}
	var files []string
	var m manifest
	for _, item := range items {
		err := filepath.WalkDir(base+"/"+item, func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel := strings.TrimPrefix(path, base+"/")
			switch {
			case slices.Contains(caches, rel):
				if entry.IsDir() {
					return filepath.SkipDir
				}
			case strings.Contains(rel, "\n"):
				return errors.New("a file name holds a line break")
			case entry.Type().IsRegular():
				files = append(files, rel)
			case entry.Type()&os.ModeSymlink != 0:
				leads, err := os.Readlink(path)
				if err != nil {
					return err
				}
				m.lines = append(m.lines, "link "+leads+"  ./"+rel)
			}
			return nil
		})
		if err != nil {
			return manifest{}, err
		}
	}
	hashed, err := hashAll(base, files)
	if err != nil {
		return manifest{}, err
	}
	m.lines = append(m.lines, hashed...)
	slices.SortFunc(m.lines, func(a, b string) int {
		_, afterA, _ := strings.Cut(a, " ")
		_, afterB, _ := strings.Cut(b, " ")
		if order := strings.Compare(afterA, afterB); order != 0 {
			return order
		}
		return strings.Compare(a, b)
	})
	return m, nil
}

func hashAll(base string, files []string) ([]string, error) {
	lines, failed := make([]string, len(files)), make([]error, len(files))
	next := make(chan int)
	var readers sync.WaitGroup
	for range min(8, runtime.NumCPU()) {
		readers.Go(func() {
			for i := range next {
				var sum string
				sum, failed[i] = hashFile(base + "/" + files[i])
				lines[i] = sum + "  ./" + files[i]
			}
		})
	}
	for i := range files {
		next <- i
	}
	close(next)
	readers.Wait()
	return lines, errors.Join(failed...)
}

func hashFile(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

type baseline struct {
	Source   string `json:"source"`
	Lock     string `json:"lock_sha256"`
	Manifest string `json:"manifest_sha256"`
	Recorded string `json:"recorded_at"`
	Files    int    `json:"files"`
}

// How a tree compares with the baseline of its checkout.
const (
	absent  = "absent"
	matched = "matched"
	changed = "changed"
	newLock = "new-lockfile"
	corrupt = "corrupt"
)

var sha256Text = regexp.MustCompile(`^[0-9a-f]{64}$`)

// compare reads the baseline at path (without its extension). lines are those
// of the recorded manifest, without what is in the caches: a baseline of
// before a cache was left out still matches.
func compare(path string, m manifest, lock string, caches []string) (state string, recorded baseline, lines []string) {
	if !exists(path + ".json") {
		return absent, recorded, nil
	}
	raw, err := os.ReadFile(path + ".json")
	if err != nil || json.Unmarshal(raw, &recorded) != nil || !sha256Text.MatchString(recorded.Lock) || !sha256Text.MatchString(recorded.Manifest) || recorded.Recorded == "" {
		return corrupt, recorded, nil
	}
	old, err := os.ReadFile(path + ".manifest")
	if err != nil {
		return corrupt, recorded, nil
	}
	for line := range strings.Lines(string(old)) {
		line = strings.TrimSuffix(line, "\n")
		_, file, _ := strings.Cut(line, "  ./")
		if !slices.ContainsFunc(caches, func(cache string) bool { return file == cache || strings.HasPrefix(file, cache+"/") }) {
			lines = append(lines, line)
		}
	}
	switch {
	case recorded.Lock != lock:
		return newLock, recorded, lines
	case recorded.Manifest == m.sum() || manifest{lines}.sum() == m.sum():
		return matched, recorded, lines
	}
	return changed, recorded, lines
}

// differences names three of the files that are not as recorded.
func differences(m manifest, recorded []string) string {
	count := map[string]int{}
	for _, line := range m.lines {
		count[line]++
	}
	for _, line := range recorded {
		count[line]--
	}
	var files []string
	for line, n := range count {
		if _, file, ok := strings.Cut(line, "  ./"); ok && n != 0 {
			files = append(files, file)
		}
	}
	slices.Sort(files)
	files = slices.Compact(files)
	if len(files) == 0 {
		return "files differ"
	}
	return strings.Join(files[:min(3, len(files))], ",")
}

func now() string { return time.Now().Format("2006-01-02T15:04:05-07:00") }
