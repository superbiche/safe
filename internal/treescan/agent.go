package treescan

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/superbiche/safe/internal/auditmachine"
	"github.com/superbiche/safe/internal/auditremote"
	"github.com/superbiche/safe/internal/audittool"
	"github.com/superbiche/safe/internal/discovery"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/privtrust"
)

// order is what the agent is asked to do on its machine.
type order struct {
	Op         string                `json:"op"`
	Verbose    bool                  `json:"verbose"`
	Target     string                `json:"target,omitempty"`
	Mode       string                `json:"mode,omitempty"`
	Fallback   bool                  `json:"fallback,omitempty"`
	Registries []privtrust.ListEntry `json:"registries,omitempty"` // the private ones of the operator
	File       string                `json:"file,omitempty"`       // a file put beside the agent
	Grype      string                `json:"grype,omitempty"`
	Indicators *indicators           `json:"indicators,omitempty"`
}

// Agent answers one order from stdin, in a copy of this program that another
// machine of the operator put here. It writes nothing outside its directory,
// but for the two orders of safe audit setup.
func Agent(version string) int {
	fail := func(err error) int {
		fmt.Fprintf(os.Stderr, "safe audit: %v\n", err)
		return 1
	}
	exe, err := os.Executable()
	if err != nil {
		return fail(err)
	}
	dir := filepath.Dir(exe)
	if !strings.HasPrefix(filepath.Base(dir), "safe-audit.") {
		return fail(errors.New(auditremote.AgentCommand + " runs only where a scan of another machine copied it"))
	}
	stdin := bufio.NewReader(os.Stdin)
	line, err := stdin.ReadBytes('\n')
	var request auditremote.Request
	var o order
	if err != nil || json.Unmarshal(line, &request) != nil || json.Unmarshal(request.Body, &o) != nil {
		return fail(errors.New("the order of the scan is not readable"))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	go func() {
		// The other side holds this open for as long as it waits.
		_, _ = io.Copy(io.Discard, stdin)
		stop()
	}()
	h := host.Visit("safe-core", version, dir)
	if o.Verbose {
		h.Caller.Set("SAFE_AUDIT_VERBOSE", "1")
	}
	if _, err := fmt.Fprintln(os.Stdout, request.Mark); err != nil {
		return fail(err)
	}
	if err := obey(ctx, h, o, os.Stdout); err != nil {
		return fail(err)
	}
	return 0
}

// visitor finds the tools of the account: those of its login PATH, which is
// the operator's there, then those of the usual directories.
func visitor(h *host.Host) *audittool.Finder {
	var dirs []string
	for _, dir := range append(strings.Split(h.Caller.Get("PATH"), ":"), audittool.ProbeDirs(h)...) {
		if filepath.IsAbs(dir) && !slices.Contains(dirs, dir) {
			dirs = append(dirs, dir)
		}
	}
	h.Caller.Set("PATH", strings.Join(dirs, ":"))
	tools := audittool.New(h)
	tools.Dirs = dirs
	return tools
}

func obey(ctx context.Context, h *host.Host, o order, out io.Writer) error {
	tools := visitor(h)
	reply := func(doc any, err error) error {
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(doc)
	}
	switch o.Op {
	case "detect":
		return reply(tools.Detect(), nil)
	case "grype-health":
		cwd, err := h.MkdirTemp("cwd.")
		if err != nil {
			return err
		}
		defer os.RemoveAll(cwd)
		return reply(grypeState(ctx, tools, cwd, o.Grype), nil)
	case "grype-update":
		cwd, err := h.MkdirTemp("cwd.")
		if err != nil {
			return err
		}
		defer os.RemoveAll(cwd)
		return reply(true, grypeUpdate(ctx, h, tools, cwd, o.Grype))
	case "install":
		return reply(installScanners(ctx, tools, o.File, h.Roots.Home+"/.local/bin"))
	case "indicators":
		root := o.Target
		if root == "" {
			root = h.Roots.Home
		}
		return reply(o.Indicators.search(ctx, h, root))
	}

	work, err := h.MkdirTemp("scan.")
	if err != nil {
		return err
	}
	base, err := physical(o.Target)
	if err != nil {
		return fmt.Errorf("cannot open the scan root %s", o.Target)
	}
	c := &collector{h: h, ctx: ctx, tools: tools, work: work, private: newPrivate(viewOf(o.Registries), work)}
	inv, err := c.discover(base, o.Mode, o.Fallback)
	if err != nil {
		return err
	}
	switch o.Op {
	case "scan":
		ev := &evidence{}
		err := c.collect(ev, base, base, inv, o.Mode, []string{})
		ev.Source = nil // the report says that this route has no source scan
		return reply(ev, err)
	case "sbom":
		tools.Cached = auditmachine.Entry{"syft": &o.File}
		sbom, err := c.runSyft(base, inv.Excludes)
		if err != nil {
			return err
		}
		return reply(sbom, ctx.Err())
	case "stage":
		files, err := stageFiles(base, inv, o.Mode, h.Dir)
		if err != nil {
			return err
		}
		return archive(ctx, base, files, out)
	}
	return errors.New("the order of the scan is not known to this version")
}

func viewOf(registries []privtrust.ListEntry) *privtrust.View {
	policy := privtrust.Policy{Registries: map[string]privtrust.Registry{}}
	for i, r := range registries {
		policy.Registries[fmt.Sprintf("r%d", i)] = privtrust.Registry{Ecosystem: r.Ecosystem, Origin: r.Origin, Namespace: r.Namespace}
	}
	return privtrust.Build(policy, privtrust.FollowState{}, nil)
}

// stageFiles lists what the scan of the other side needs of this tree.
func stageFiles(base string, inv *discovery.Inventory, mode, own string) ([]string, error) {
	files := slices.Clone(inv.Sources)
	switch mode {
	case "deps":
		files = slices.Clone(inv.Manifests)
	case "full":
		// Everything but the nested repositories and what is on another machine,
		// installed trees included.
		files = nil
		err := filepath.WalkDir(base, func(path string, entry fs.DirEntry, err error) error {
			switch {
			case err != nil && path == base:
				return err
			case err != nil:
				return nil // an unreadable subtree is not in the copy
			case entry.IsDir() && (path == own || slices.Contains(inv.Nested, path) || slices.Contains(inv.Remote, path)):
				return filepath.SkipDir
			case slices.Contains(inv.Remote, path): // a file mounted from another machine
			case entry.Name() == npmrc && !entry.Type().IsRegular():
				files = append(files, path)
				if entry.IsDir() {
					return filepath.SkipDir
				}
			case entry.Type().IsRegular():
				files = append(files, path)
			}
			return nil
		})
		return files, err
	}
	addRegular := func(path string) {
		if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() && !slices.Contains(files, path) {
			files = append(files, path)
		}
	}
	if mode == "deps" {
		// Registry selection, workspace boundaries and lockfiles read by
		// local scanners must travel with the manifests.
		dirs := append([]string{base}, inv.Roots...)
		for _, dir := range dirs {
			for _, name := range []string{"pnpm-workspace.yaml", "requirements.lock"} {
				addRegular(filepath.Join(dir, name))
			}
			if path := filepath.Join(dir, npmrc); exists(path) && !slices.Contains(files, path) {
				files = append(files, path)
			}
		}
		if root, err := os.OpenRoot(base); err == nil {
			defer root.Close()
			seen := map[string]bool{}
			var walkReq func(string)
			walkReq = func(file string) {
				clean := filepath.Clean(file)
				if seen[clean] {
					return
				}
				seen[clean] = true
				rel, err := filepath.Rel(base, clean)
				if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
					return
				}
				f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
				if err != nil {
					return
				}
				info, statErr := f.Stat()
				var raw []byte
				if statErr == nil && info.Mode().IsRegular() {
					raw, statErr = io.ReadAll(f)
				}
				f.Close()
				if statErr != nil || !info.Mode().IsRegular() {
					return
				}
				if !slices.Contains(files, clean) {
					files = append(files, clean)
				}
				for _, line := range requirementLines(raw) {
					other, ok := included(strings.TrimSpace(line))
					if !ok || other == "" || strings.Contains(other, "://") {
						continue
					}
					if !filepath.IsAbs(other) {
						other = filepath.Join(filepath.Dir(clean), other)
					}
					walkReq(other)
				}
			}
			for _, file := range slices.Clone(files) {
				if isRequirementsName(file) {
					walkReq(file)
				}
			}
		}
	}
	// What pip resolves for a pyproject can be declared beside it.
	for _, root := range inv.Roots {
		for _, name := range []string{"setup.cfg", "setup.py"} {
			if regular(filepath.Join(root, "pyproject.toml")) {
				addRegular(filepath.Join(root, name))
			}
		}
	}
	return files, nil
}

// archive writes the files as a compressed tar, which staging.Archive reads.
// A file that changes or goes away ends it: half a tree must not be scanned
// as a whole one.
func archive(ctx context.Context, base string, files []string, out io.Writer) error {
	root, err := os.OpenRoot(base)
	if err != nil {
		return err
	}
	defer root.Close()
	compressed := gzip.NewWriter(out)
	writer := tar.NewWriter(compressed)
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return err
		}
		name, err := filepath.Rel(base, file)
		if err == nil {
			err = add(root, name, writer)
		}
		if err != nil {
			return fmt.Errorf("cannot copy the project: %w", err)
		}
	}
	if err := writer.Close(); err != nil {
		return err
	}
	return compressed.Close()
}

// npmrc says which registry the packages of a project come from. Where there
// is one that the copy cannot hold, unreadNpmrc stands for it: without a file
// the other side would ask the operator's registry about private names.
const (
	npmrc       = ".npmrc"
	unreadNpmrc = "registry=not-read\n"
)

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func add(root *os.Root, name string, writer *tar.Writer) error {
	config := filepath.Base(name) == npmrc
	file, info, err := open(root, name, config)
	if err != nil {
		if _, gone := root.Lstat(name); gone != nil || !config {
			return err
		}
		if err := writer.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "./" + name, Mode: 0o600, Size: int64(len(unreadNpmrc))}); err != nil {
			return err
		}
		_, err = io.WriteString(writer, unreadNpmrc)
		return err
	}
	defer file.Close()
	header := &tar.Header{Typeflag: tar.TypeReg, Name: "./" + name, Mode: int64(info.Mode().Perm()), Size: info.Size(), ModTime: info.ModTime()}
	if err := writer.WriteHeader(header); err != nil {
		return err
	}
	_, err = io.CopyN(writer, file, info.Size())
	return err
}

// open opens a regular file of the project. With links it follows one that
// stays in the project, as npm does for its configuration: root opens nothing
// outside it.
func open(root *os.Root, name string, links bool) (*os.File, fs.FileInfo, error) {
	flags := os.O_RDONLY | syscall.O_NONBLOCK
	if !links {
		flags |= syscall.O_NOFOLLOW
	}
	file, err := root.OpenFile(name, flags, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%s is no longer a regular file", name)
	}
	if err != nil {
		file.Close()
		return nil, nil, err
	}
	return file, info, nil
}
