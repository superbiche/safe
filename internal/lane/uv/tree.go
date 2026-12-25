//go:build linux

package uv

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/csv"
	"errors"
	"hash"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/projectlane"
)

// The environment is held to the plan in three steps:
//
//   - uv checks every wheel it downloads against the sha256 of the judged
//     uv.lock, and keeps it in a cache that only the lane writes to;
//   - the environment has exactly the packages, by name and version, that uv
//     said the plan installs here;
//   - every file in it is one that the RECORD of a wheel lists, with the digest
//     it lists, or one of the few that a virtual environment consists of.
//
// What stays unproved is in assumptions and limits.

// treeName is the one directory the lane installs in.
const treeName = ".venv"

// assumptions say what the check takes as given.
var assumptions = []string{
	"install_command_trusted: the install command is the operator's uv with builds off; it runs with the installing user's filesystem access and its writes are not confined",
	"digests_checked_by_uv: uv compares each wheel it downloads with the sha256 in the judged uv.lock; a wheel that is in the lane's own cache already was compared when it was fetched",
	"selection_rests_on_uv: which packages and which wheels of the plan this machine needs is uv's answer",
}

// limits are what a passing check does not attest.
var limits = []string{
	"files are compared with the RECORD of their own wheel, not with the archive again",
	"the programs in .venv/bin and the files of the virtual environment itself are uv's; a .pth file of a package runs whenever Python starts",
	"the files that --compile-bytecode makes are what Python wrote, and are not compared",
	"the project's own packages are built after this check, by their own build backend",
}

// treeCheck compares what was installed with the plan.
func (c *command) treeCheck() func(context.Context, map[string]string) (projectlane.TreeReport, error) {
	return func(ctx context.Context, trees map[string]string) (projectlane.TreeReport, error) {
		report := projectlane.TreeReport{Limits: limits}
		tree, ok := trees[""]
		if !ok {
			return report, errors.New("uv made no environment")
		}
		report.Absent = max(0, len(c.plan.packages)-len(c.wanted)-len(c.own))
		sites, _ := filepath.Glob(tree + "/lib/python*/site-packages")
		if len(sites) != 1 {
			return report, errors.New("uv made an environment without its one site-packages directory")
		}
		site := strings.TrimPrefix(sites[0], tree+"/")
		wheels, problems := inventory(tree, site, c.wanted)
		if len(problems) == 0 {
			problems = compareFiles(ctx, tree, site, wheels, c.compiled)
		}
		if ctx.Err() != nil {
			return report, ctx.Err()
		}
		report.Problems, report.Checked = problems, len(c.wanted)
		for _, item := range c.wanted {
			report.Present = append(report.Present, projectlane.TreePresent{Name: item.name, Version: item.version, Path: item.name + "@" + item.version})
		}
		return report, nil
	}
}

// claim is what a RECORD says about one file: a digest, or none for the few
// files that cannot have one.
type claim struct {
	owner  installed
	digest string
}

// inventory holds the names and versions in the environment to the plan and
// reads the RECORD of each package: the claims on every file, by its path in
// the tree.
func inventory(tree, site string, wanted []installed) (claims map[string][]claim, problems []projectlane.TreeProblem) {
	entries, err := os.ReadDir(tree + "/" + site)
	if err != nil {
		return nil, []projectlane.TreeProblem{{Path: site, Problem: projectlane.TreeUnreadable, Detail: "uv made no such directory"}}
	}
	left := map[string]installed{}
	for _, item := range wanted {
		left[item.name] = item
	}
	claims = map[string][]claim{}
	for _, entry := range entries {
		stem, ok := strings.CutSuffix(entry.Name(), ".dist-info")
		if !ok {
			continue
		}
		name, version, _ := strings.Cut(stem, "-")
		name = normal(name)
		at := site + "/" + entry.Name()
		item, asked := left[name]
		delete(left, name)
		problem := projectlane.TreeProblem{Path: at, Name: name, Version: item.version, FoundName: name, FoundVersion: version}
		switch {
		case !asked:
			problem.Problem = projectlane.TreeNotInLockfile
		case !sameVersion(version, item.version):
			problem.Problem = projectlane.TreeWrongVersion
		default:
			if err := readRecord(tree, site, entry.Name(), item, claims); err != nil {
				problem.Problem, problem.Detail = projectlane.TreeUnreadable, "its RECORD cannot be used: "+err.Error()
			}
		}
		if problem.Problem != "" {
			problems = append(problems, problem)
		}
	}
	for _, name := range sortedKeys(left) {
		problems = append(problems, projectlane.TreeProblem{Path: site, Problem: projectlane.TreeMissing, Name: name, Version: left[name].version})
	}
	return claims, problems
}

func readRecord(tree, site, info string, item installed, claims map[string][]claim) error {
	raw, err := lane.ReadFile(tree + "/" + site + "/" + info + "/RECORD")
	if err != nil {
		return errors.New("it cannot be read")
	}
	rows, err := csv.NewReader(strings.NewReader(string(raw))).ReadAll()
	if err != nil {
		return errors.New("it is not a list of files")
	}
	for _, row := range rows {
		if len(row) != 3 {
			return errors.New("it is not a list of files")
		}
		name := path.Join(site, row[0])
		if path.IsAbs(row[0]) || name == ".." || strings.HasPrefix(name, "../") {
			return errors.New("it lists a file outside the environment")
		}
		claims[name] = append(claims[name], claim{item, row[1]})
	}
	return nil
}

// scaffold are the files of a virtual environment itself. uv adds a script of
// activation for one more shell from time to time (.xsh in uv 0.13).
var scaffold = regexp.MustCompile(`\A(?:pyvenv\.cfg|\.gitignore|CACHEDIR\.TAG|\.lock` +
	`|bin/(?:activate(?:\.[a-z0-9]+)?|activate_this\.py|deactivate\.bat|pydoc\.bat)` +
	`|lib/python[0-9.]+/site-packages/_virtualenv\.(?:py|pth))\z`)

var pythonLink = regexp.MustCompile(`\Abin/(?:python|pypy|graalpy)[0-9.]*t?\z`)

// compareFiles holds every file of the environment to the claims on it.
func compareFiles(ctx context.Context, tree, site string, claims map[string][]claim, compiled bool) (problems []projectlane.TreeProblem) {
	var found sync.Mutex
	add := func(p projectlane.TreeProblem) {
		found.Lock()
		defer found.Unlock()
		problems = append(problems, p)
	}
	type job struct{ name string }
	jobs := make(chan job)
	var readers sync.WaitGroup
	for range 8 {
		readers.Go(func() {
			for j := range jobs {
				if ctx.Err() == nil {
					if why, owner := differs(tree+"/"+j.name, claims[j.name]); why != "" {
						add(projectlane.TreeProblem{Path: j.name, Problem: projectlane.TreeWrongOrigin, Name: owner.name, Version: owner.version, Detail: why})
					}
				}
			}
		})
	}
	seen := map[string]bool{}
	// The tree is given through an open directory, whose name is a link.
	err := filepath.WalkDir(tree+"/.", func(at string, entry fs.DirEntry, err error) error {
		if err != nil || ctx.Err() != nil {
			return errors.Join(err, ctx.Err())
		}
		if entry.IsDir() {
			return nil
		}
		name := strings.TrimPrefix(at, tree+"/")
		switch {
		case entry.Type()&os.ModeSymlink != 0:
			if !pythonLink.MatchString(name) && name != "lib64" {
				add(projectlane.TreeProblem{Path: name, Problem: projectlane.TreeSymlink, Detail: "no wheel can hold a link"})
			}
		case !entry.Type().IsRegular():
			add(projectlane.TreeProblem{Path: name, Problem: projectlane.TreeUnreadable, Detail: "it is a special file"})
		case len(claims[name]) > 0:
			seen[name] = true
			jobs <- job{name}
		case scaffold.MatchString(name), compiled && path.Base(path.Dir(name)) == "__pycache__" && strings.HasSuffix(name, ".pyc"):
		default:
			add(projectlane.TreeProblem{Path: name, Problem: projectlane.TreeNotInLockfile, Detail: "no package of the plan has it"})
		}
		return nil
	})
	close(jobs)
	readers.Wait()
	if err != nil {
		add(projectlane.TreeProblem{Path: treeName, Problem: projectlane.TreeUnreadable, Detail: err.Error()})
	}
	for _, name := range sortedKeys(claims) {
		if !seen[name] {
			owner := claims[name][0].owner
			add(projectlane.TreeProblem{Path: name, Problem: projectlane.TreeMissing, Name: owner.name, Version: owner.version})
		}
	}
	return problems
}

// differs says how a file is not what its wheel lists. Two wheels can bring the
// same path: the file is then the one of either.
func differs(file string, claims []claim) (why string, owner installed) {
	owner = claims[0].owner
	for _, c := range claims {
		if c.digest == "" {
			if strings.HasSuffix(file, "/RECORD") || strings.HasSuffix(file, ".pyc") {
				return "", owner
			}
			why = "its wheel lists it without a digest"
			continue
		}
		kind, want, _ := strings.Cut(c.digest, "=")
		have, err := digest(file, kind)
		if err != nil {
			return err.Error(), owner
		}
		if have == strings.TrimRight(want, "=") {
			return "", owner
		}
		why = "it is not the file its wheel lists"
	}
	return why, owner
}

func digest(file, kind string) (string, error) {
	var sum hash.Hash
	switch kind {
	case "sha256":
		sum = sha256.New()
	case "sha384":
		sum = sha512.New384()
	case "sha512":
		sum = sha512.New()
	default:
		return "", errors.New("its wheel lists it with a digest that proves nothing (" + kind + ")")
	}
	open, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer open.Close()
	if _, err := io.Copy(sum, open); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(sum.Sum(nil)), nil
}
