package pkgaudit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/strictjson"
)

// The Socket scores already read are kept for some days, one file for each
// exact version. The operator can name another directory than safe's own, and
// a directory can be shared: other machines then write in it, and so can every
// program that runs on them. So safe notes in its own cache which entries it
// wrote. The others can only warn: a score nobody can answer for must not make
// a verdict better.

const cacheSchema = 1

type cacheIdentity struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
}

type cacheSource struct {
	Envelope int    `json:"envelope"`
	Name     string `json:"name"`
}

var socketSource = cacheSource{Envelope: 1, Name: "socket"}

type cacheEntry struct {
	Schema    int           `json:"schema"`
	Source    cacheSource   `json:"source"`
	Identity  cacheIdentity `json:"identity"`
	FetchedAt int64         `json:"fetched_at"`
	Result    *envelope     `json:"result"`
}

// key names the file of an identity.
func (id cacheIdentity) key() string {
	raw, _ := json.Marshal(struct {
		Identity cacheIdentity `json:"identity"`
		Schema   int           `json:"schema"`
		Source   cacheSource   `json:"source"`
	}{id, cacheSchema, socketSource})
	return digest(raw)
}

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// scoreCache is where the scores are. witness is empty when no other machine
// writes there.
type scoreCache struct {
	dir     string
	witness string
	life    time.Duration
}

// scores resolves the directory. A relative one in the configuration would be
// the caller's current directory, where a project can put a file: it is
// refused, and safe's own applies.
func (a *Auditor) scores() scoreCache {
	own := a.host.Roots.Cache + "/socket"
	cache := scoreCache{dir: own, life: time.Duration(a.install().cacheDays) * 24 * time.Hour}
	dir := text(member(a.install().install, "socket", "cache_dir"))
	if dir == "~" {
		dir = a.host.Roots.Home
	} else if rest, ok := strings.CutPrefix(dir, "~/"); ok {
		dir = a.host.Roots.Home + "/" + rest
	}
	if strings.HasPrefix(dir, "/") && !strings.ContainsFunc(dir, unicode.IsControl) && filepath.Clean(dir) != own {
		cache.dir, cache.witness = dir, a.host.Roots.Cache+"/socket-own"
	}
	return cache
}

// ours reports whether this machine wrote the entry.
func (c scoreCache) ours(key string, raw []byte) bool {
	if c.witness == "" {
		return true
	}
	noted, err := os.ReadFile(c.witness + "/" + key)
	return err == nil && string(noted) == digest(raw)
}

var (
	errNoEntry      = errors.New("no entry")
	errInvalidEntry = errors.New("not a valid entry")
)

// read gives the entry of an identity and its age. An entry from the future
// is not valid: nothing says how old it is.
func (c scoreCache) read(id cacheIdentity, now time.Time) (result *envelope, age time.Duration, own bool, err error) {
	path := c.dir + "/" + id.key() + ".json"
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, 0, false, errNoEntry
	}
	raw, err := jsonfile.ReadRegular(path)
	if err != nil {
		return nil, 0, false, err
	}
	if err := strictjson.ExactDocument(raw); err != nil {
		return nil, 0, false, errInvalidEntry
	}
	if err := strictjson.RejectRepeatedMembers(raw); err != nil {
		return nil, 0, false, errInvalidEntry
	}
	var entry cacheEntry
	document, err := decode(raw)
	if err != nil || json.Unmarshal(raw, &entry) != nil ||
		entry.Schema != cacheSchema || entry.Source != socketSource || entry.Identity != id || entry.FetchedAt < 0 {
		return nil, 0, false, errInvalidEntry
	}
	if result, err = readEnvelope(member(document, "result")); err != nil {
		return nil, 0, false, errInvalidEntry
	}
	// The clocks of two machines are never quite the same.
	age = now.Sub(time.Unix(entry.FetchedAt, 0))
	if age < -5*time.Minute {
		return nil, 0, false, errInvalidEntry
	}
	return result, max(age, 0), c.ours(id.key(), raw), nil
}

// cachedScore looks a version up. own is a score this machine read, and
// foreign one it did not. An old score of its own is only context: own then
// has no result, and says what the last score was.
func (a *Auditor) cachedScore(ecosystem, name, version string) (own, foreign socketReading) {
	cache := a.scores()
	if cache.life <= 0 {
		return own, foreign
	}
	result, age, ours, err := cache.read(cacheIdentity{ecosystem, name, version}, a.now())
	if err != nil {
		return own, foreign
	}
	if age > cache.life {
		if score := result.Data.Self.Score.Overall.String(); plainScore.MatchString(score) {
			own.staleScore, own.staleDays = score, int((age+24*time.Hour-1)/(24*time.Hour))
		}
		return own, foreign
	}
	reading := socketReading{Status: "ok", Available: true, Result: result, Cached: true, CacheAge: age}
	if ours {
		return reading, foreign
	}
	return own, reading
}

// keepScore keeps the score an audit read, unless it only reads.
func (a *Auditor) keepScore(ecosystem, name, version string, result *envelope) {
	if !a.readOnly {
		a.storeScore(ecosystem, name, version, result)
	}
}

// storeScore keeps a score. A failure only costs another question.
func (a *Auditor) storeScore(ecosystem, name, version string, result *envelope) {
	cache := a.scores()
	if cache.life <= 0 {
		return
	}
	id := cacheIdentity{ecosystem, name, version}
	raw, err := jsonfile.Encode(cacheEntry{cacheSchema, socketSource, id, a.now().Unix(), result})
	if err != nil || privateDir(cache.dir) != nil {
		return
	}
	if cache.witness != "" {
		// The note comes first: an entry without its note is a stranger's.
		if privateDir(cache.witness) != nil || replaceFile(cache.witness+"/"+id.key(), []byte(digest(raw))) != nil {
			return
		}
	}
	replaceFile(cache.dir+"/"+id.key()+".json", raw) //nolint:errcheck
}

func privateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

// replaceFile writes a file that a reader sees whole or not at all.
func replaceFile(path string, data []byte) error {
	staged, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(staged.Name())
	_, err = staged.Write(data)
	if err = errors.Join(err, staged.Close()); err != nil {
		return err
	}
	return os.Rename(staged.Name(), path)
}
