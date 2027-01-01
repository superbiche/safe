// Package maintenance wires public Sas collection and offline Relais
// planning into safe audit. Ordinary install paths never import a decision
// from this package.
package maintenance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/sas"
	"github.com/superbiche/safe/internal/sas/catalog"
	"github.com/superbiche/safe/internal/strictjson"
)

const sasHelp = `usage: safe audit sas collect --watch <trusted-public-list.json> [--archives <private-composer-dir>] [--packagist advisories] [--socket prefetch]
       safe audit sas probe --watch <trusted-public-list.json>
       safe audit sas unavailable --watch <trusted-public-list.json>
       safe audit sas pack --watch <trusted-public-list.json> --out-dir <private-directory>
       safe audit sas supplement --watch <trusted-public-list.json> --input <trusted-observation.json> [--socket prefetch]
       safe audit sas keygen --out <new-private-directory>
       safe audit sas sign --watch <trusted-public-list.json> --input <observation.json> --key <private.pem> [--out-dir <private-directory>]
       safe audit sas verify --bundle <signed.json> --trust <trusted-public.pem>
       safe audit sas verify --feed <mirror-dir> --watch <trusted-public-list.json> --trust <trusted-public.pem>
       safe audit sas installed --tool <name@version> --node-modules <dir>
           (--bundle <signed.json> | --feed <mirror-dir> --watch <trusted-public-list.json>) --trust <trusted-public.pem>

Probe reads public headers sequentially within 30 seconds for the whole
list. Check status and the not_listed count even on exit 0. Only collect
measures releases. Unavailable records a failed batch offline with no
artifacts or signals. Supplement can add a missing Grype batch and
cached Socket checks before signing. Protect the collector handoff.
Pack prepares an offline transfer for a disposable Linux collector. Use a
trusted static build and check the archive digest before extracting it.
Keep the signer separate and pin the public key independently.
These observations grant no install permission.
Use --out-dir to retain distinct signed results. Check availability and the
per-candidate coverage gaps even when the command succeeds.
With --feed use a local mirror of --out-dir and an independent watchlist.
The newest signed observation wins even when it reports an outage.
List an npm_optional_of parent and the public npm_install_as alias, if
different, to check a tool's exact platform package with its launcher.
Installed compares manifests offline. Exit 0 means the report was written.
Read all_manifests_match separately from npm_group.checks. If the launcher
is missing, check that --node-modules names the directory itself, inside
the intended prefix. This command never checks file integrity or runs the tool.
For npm only, --socket prefetch uses the shared daily Socket budget.
For Composer, --packagist advisories adds the public Packagist advisory
list for each approved name. A missing list leaves a coverage gap.
Without that option, supplement is offline and both commands read cached
Socket results only.
`
const relaisHelp = `usage: safe audit relais inventory --project <dir> --ecosystem <npm|composer> [--profile <production|production-legacy-peers>]
       safe audit relais watch --project <dir> --ecosystem <npm|composer> [--head <candidate-lock>] [--known-public <trusted-npm-watch>]
       safe audit relais select --project <dir> --policy <policy.json>
           [--baseline <trusted-inventory.json>] [(--bundle <signed.json> | --feed <mirror-dir> --watch <trusted-public-list.json>) --trust <trusted-public.pem>]
       safe audit relais campaign --project <dir> --policy <policy-or-array.json>
           [--candidates <versions.json>] [--pins update]
           [--candidate <resolved-dir> [--renovate-selection <selection.json>]]
           [--baseline <trusted-inventory.json>]
           [--scope subset] [--archives <local-composer-dir>]
           [(--bundle <signed.json> | --feed <mirror-dir> --watch <trusted-public-list.json>) --trust <trusted-public.pem>]
       safe audit relais compare --project <dir> --policy <policy.json> --archives <local-composer-dir>
           [--head <candidate-lock>] [(--bundle <signed.json> | --feed <mirror-dir> --watch <trusted-public-list.json>) --trust <trusted-public.pem>]
           [--events <response.json> [--mitigation <evidence-file>]]
       safe audit relais plan --project <dir> --policy <policy.json>
           [--head <candidate-lock>] [--baseline <trusted-inventory.json>]
           [(--bundle <signed.json> | --feed <mirror-dir> --watch <trusted-public-list.json>) --trust <trusted-public.pem>]
           [--archives <local-composer-dir>]
           [--service <deployed-dir> --smoke <trusted-smoke.json>]
           [--deployment in-place [--baseline-lock <original-lock>]]
           [--events <response.json> [--mitigation <evidence-file>]]

Offline observation only. Retain the inventory with the deployment record.
Campaign chooses exact resolver inputs from measured upgrades. Set name
and from, omit to. Use --candidates to restrict selection to a local
array of {name,version} pairs. Use --pins update for exact root pins, --scope subset
for mixed Composer archives. Repeat with --candidate and explicit scripts
to check the resolved manifest and lock. Add --renovate-selection to compare
the original selection with fresh evidence and the bot's actual lock.
No command changes the project.
Compare checks installed Composer files against a signed public subset.
Use collect --packagist advisories. A comparison always leaves the whole
deployment open. Only plan checks the full deployment and service proof.
For npm --omit=dev or Composer --no-dev, use --profile production on
inventory and pass that inventory as --baseline to select and plan.
Use production-legacy-peers only for npm --omit=dev --legacy-peer-deps.
Record the same profile for the tested service.
For in-place updates keep predeployment from the first plan in the trusted
smoke result. Use --baseline-lock to use a retained copy outside the cache.
With no fix or missing evidence, the response clock and mitigation still apply.
`

type Runner struct {
	Host           *host.Host
	Origin         sas.Origin
	Blocked        sas.LocalBlock
	SocketDisabled func(string) bool
	Prefetch       func(context.Context, string, []cidelta.IdentityReading) (string, error)
	Grype          func(context.Context, []cidelta.IdentityReading) []cidelta.AdvisorySignal
	CachedSocket   func(string, string, string) cidelta.SocketSignal
}

type options map[string]string

func parse(args []string, required, optional string) (options, error) {
	values := options{}
	allowed := strings.Fields(required + " " + optional)
	invalid := errors.New("missing, repeated or unknown option")
	for len(args) > 0 {
		if len(args) < 2 || !strings.HasPrefix(args[0], "--") || args[1] == "" || strings.HasPrefix(args[1], "--") {
			return nil, invalid
		}
		name := args[0][2:]
		if !slices.Contains(allowed, name) || values[name] != "" {
			return nil, invalid
		}
		values[name] = args[1]
		args = args[2:]
	}
	for _, k := range strings.Fields(required) {
		if values[k] == "" {
			return nil, invalid
		}
	}
	return values, nil
}

// Read a bounded regular file from one descriptor. A pipe must never make
// the offline observer hang. Error messages do not quote document contents.
func read(path string, max int64, private bool) ([]byte, error) {
	return readAt(nil, path, max, private)
}

func readAt(root *os.Root, path string, max int64, private bool) ([]byte, error) {
	bad := errors.New("unreadable, oversized or non-regular input")
	stat, open := os.Lstat, os.OpenFile
	if root != nil {
		stat, open = root.Lstat, root.OpenFile
	}
	pre, err := stat(path)
	if err != nil || !pre.Mode().IsRegular() {
		return nil, bad
	}
	f, err := open(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, bad
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(pre, info) || info.Size() > max {
		return nil, bad
	}
	if private && root != nil && !privateToCaller(info) {
		return nil, bad
	}
	if private && info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("the private key must be readable by its owner only")
	}
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(raw)) > max {
		return nil, bad
	}
	return raw, nil
}

func (r Runner) policy() (projectlane.ReleasePolicy, error) {
	file := r.Host.Roots.Config + "/run/config.json"
	if _, err := os.Lstat(file); errors.Is(err, os.ErrNotExist) {
		return lane.Cooldown(nil)
	}
	raw, err := read(file, sas.MaxDocument, false)
	if err != nil || strictjson.ExactDocument(raw) != nil || strictjson.RejectRepeatedMembers(raw) != nil {
		return projectlane.ReleasePolicy{}, errors.New("unreadable local cooldown policy")
	}
	p, err := lane.Cooldown(raw)
	if err != nil {
		return p, errors.New("invalid local cooldown policy")
	}
	return p, nil
}

func (r Runner) Run(ctx context.Context, name string, args []string) int {
	help := sasHelp
	if name == "relais" {
		help = relaisHelp
	}
	if len(args) == 0 || args[0] == "help" || slices.Contains(args, "--help") || slices.Contains(args, "-h") {
		if _, err := io.WriteString(r.Host.Stdout, help); err != nil {
			return 1
		}
		return 0
	}
	view, err := privtrust.Load(privtrust.StoresForConfigRoot(r.Host.Roots.Config))
	if err != nil {
		return r.Host.Refuse(1, "safe audit %s: unreadable private registry policy, repair it and retry", name)
	}
	r.Origin.Public = func(eco, pkg string) bool { return view.Match(eco, pkg).Lane == "none" }
	out, err := r.execute(ctx, name+" "+args[0], args[1:])
	if err != nil {
		return r.Host.Refuse(1, "safe audit %s: %v (see safe audit %s --help)", name, err, name)
	}
	if s, ok := out.(sas.Snapshot); ok {
		if counts := s.Counts(); counts.Observed < counts.Requested {
			r.Host.Errorf("safe audit sas: measured %d of %d requested releases, inspect results[].gap before publication", counts.Observed, counts.Requested)
		}
	}
	if err := json.NewEncoder(r.Host.Stdout).Encode(out); err != nil {
		return 1
	}
	return 0
}

func (r Runner) publicList(file string) (sas.Watch, error) {
	w, err := readWatch(file)
	if err != nil {
		return sas.Watch{}, err
	}
	return w, w.Check(r.Origin.Clock(), r.Origin.Public)
}

func readWatch(file string) (sas.Watch, error) {
	raw, err := read(file, sas.MaxDocument, false)
	w, parseErr := sas.ParseWatch(raw)
	if err != nil || parseErr != nil {
		return sas.Watch{}, errors.New("invalid public watchlist")
	}
	return w, nil
}

func (r Runner) execute(ctx context.Context, command string, args []string) (any, error) {
	switch command {
	case "sas probe", "sas unavailable":
		o, err := parse(args, "watch", "")
		if err != nil {
			return nil, err
		}
		w, err := readWatch(o["watch"])
		if err != nil {
			return nil, err
		}
		if command == "sas probe" {
			return r.Origin.Probe(ctx, w)
		}
		return r.Origin.Unavailable(w)
	case "sas pack":
		o, err := parse(args, "watch out-dir", "")
		if err != nil {
			return nil, err
		}
		w, err := r.publicList(o["watch"])
		if err != nil {
			return nil, err
		}
		return r.pack(ctx, w, o["out-dir"])
	case "sas keygen":
		o, err := parse(args, "out", "")
		if err != nil {
			return nil, err
		}
		if err = sas.Generate(o["out"]); err != nil {
			return nil, errors.New("could not create a new private Sas key directory")
		}
		return json.RawMessage(`{"schema_version":1,"private_key":"private.pem","public_key":"public.pem"}`), nil
	case "sas collect", "sas supplement", "sas sign":
		required, optional := "watch", "archives socket packagist"
		if command == "sas sign" {
			required += " input key"
			optional = "out-dir"
		} else if command == "sas supplement" {
			required += " input"
			optional = "socket"
		}
		o, err := parse(args, required, optional)
		if err != nil {
			return nil, err
		}
		w, err := r.publicList(o["watch"])
		if err != nil {
			return nil, err
		}
		var prefetch func(context.Context, string, []cidelta.IdentityReading) error
		if mode := o["socket"]; mode != "" {
			if mode != "prefetch" || w.Ecosystem != cidelta.EcosystemNPM || r.Prefetch == nil {
				return nil, errors.New("use --socket prefetch only with an npm watchlist")
			}
			prefetch = func(ctx context.Context, eco string, items []cidelta.IdentityReading) error {
				summary, err := r.Prefetch(ctx, eco, items)
				if err != nil {
					return err
				}
				r.Host.Errorf("safe audit sas: %s", summary)
				return nil
			}
		}
		if command == "sas collect" {
			if mode := o["packagist"]; mode != "" {
				if mode != "advisories" || w.Ecosystem != cidelta.EcosystemComposer {
					return nil, errors.New("use --packagist advisories only with a Composer watchlist")
				}
				r.Origin.Packagist = catalog.PackagistAdvisories
			}
			if prefetch != nil {
				read := r.Origin.Signals
				r.Origin.Signals = func(ctx context.Context, eco string, items []cidelta.IdentityReading) ([]cidelta.SignalReadings, error) {
					if err := prefetch(ctx, eco, items); err != nil {
						return nil, err
					}
					return read(ctx, eco, items)
				}
			}
			if dir := o["archives"]; dir != "" {
				if w.Ecosystem != "composer" {
					return nil, errors.New("archive staging requires a Composer watchlist")
				}
				r.Origin.Archives, err = privateDirectory(dir, "Composer archives")
				if err != nil {
					return nil, err
				}
				defer r.Origin.Archives.Close()
			}
			return r.Origin.Collect(ctx, w)
		}
		var s sas.Snapshot
		raw, err := read(o["input"], sas.MaxDocument, false)
		if err != nil || sas.Decode(raw, &s) != nil {
			return nil, errors.New("invalid observation")
		}
		if command == "sas supplement" {
			return r.Origin.Supplement(ctx, w, s, sas.LocalChecks{
				Blocked: r.Blocked, Grype: r.Grype, Socket: r.CachedSocket, Prefetch: prefetch,
			})
		}
		key, err := read(o["key"], 8192, true)
		if err != nil {
			return nil, err
		}
		signed, err := sas.Sign(s, w, key, r.Origin.Clock(), r.Origin.Public)
		if err != nil {
			return nil, errors.New("cannot sign observation, check the watchlist, credentials, timestamps and coverage")
		}
		if dir := o["out-dir"]; dir != "" {
			return storeBundle(ctx, dir, signed, s)
		}
		return json.RawMessage(signed), nil
	case "sas verify", "sas installed":
		required := "trust"
		if command == "sas installed" {
			required += " tool node-modules"
		}
		o, err := parse(args, required, "bundle feed watch")
		if err != nil {
			return nil, err
		}
		if err := o.observationSource(false); err != nil {
			return nil, err
		}
		v, err := r.verify(ctx, o)
		if err != nil {
			return nil, err
		}
		p, err := r.policy()
		if err != nil {
			return nil, err
		}
		report, err := v.Report(p, r.Blocked)
		if err != nil {
			return nil, err
		}
		if command == "sas installed" {
			return r.installed(ctx, report, o["tool"], o["node-modules"])
		}
		return report, nil
	case "relais watch":
		o, err := parse(args, "project ecosystem", "head known-public")
		if err != nil {
			return nil, err
		}
		known := map[string]bool{}
		platform := runtime.GOOS + "/" + runtime.GOARCH
		if file := o["known-public"]; file != "" {
			w, err := r.publicList(file)
			if err != nil || o["ecosystem"] != cidelta.EcosystemNPM || w.Ecosystem != o["ecosystem"] || w.Platform != platform {
				return nil, errors.New("use --known-public with a trusted npm watchlist for this platform")
			}
			for _, target := range w.Public {
				known[target.Name] = true
			}
		}
		base, err := lock(o["project"], o["ecosystem"])
		if err != nil {
			return nil, err
		}
		locks := [][]byte{base}
		if o["head"] != "" {
			head, err := read(o["head"], maxLock, false)
			if err != nil {
				return nil, err
			}
			locks = append(locks, head)
		}
		w, err := sas.WatchForLocks(o["ecosystem"], platform, r.Origin.Public, known, locks...)
		if err != nil {
			return nil, err
		}
		return w, nil
	case "relais inventory":
		o, err := parse(args, "project ecosystem", "profile")
		if err != nil {
			return nil, err
		}
		return r.inventoryForProfile(o["project"], o["ecosystem"], o["profile"])
	case "relais campaign":
		o, err := parse(args, "project policy", "pins candidates candidate renovate-selection baseline scope archives bundle trust feed watch")
		if err != nil {
			return nil, err
		}
		if err := o.observationSource(true); err != nil {
			return nil, err
		}
		if o["renovate-selection"] != "" && o["candidate"] == "" {
			return nil, errors.New("--renovate-selection requires --candidate with the resolved manifest and lock")
		}
		return r.campaign(ctx, o)
	case "relais compare":
		o, err := parse(args, "project policy archives", "head bundle trust feed watch events mitigation")
		if err != nil {
			return nil, err
		}
		if err := o.observationSource(true); err != nil {
			return nil, err
		}
		if o["mitigation"] != "" && o["events"] == "" {
			return nil, errors.New("provide a trusted event record with mitigation evidence")
		}
		return r.compareComposer(ctx, o)
	case "relais select", "relais plan":
		optional := "baseline bundle trust feed watch"
		if command == "relais plan" {
			optional += " head service smoke archives events mitigation deployment baseline-lock"
		}
		o, err := parse(args, "project policy", optional)
		if err != nil {
			return nil, err
		}
		if err := o.observationSource(true); err != nil {
			return nil, err
		}
		if (o["service"] == "") != (o["smoke"] == "") {
			return nil, errors.New("pair service with smoke")
		}
		if o["mitigation"] != "" && o["events"] == "" {
			return nil, errors.New("provide a trusted event record with mitigation evidence")
		}
		if mode := o["deployment"]; mode != "" && (mode != "in-place" || o["baseline"] == "" || o["head"] == "") {
			return nil, errors.New("use --deployment in-place with an explicit baseline and candidate lock")
		}
		if o["baseline-lock"] != "" && o["deployment"] != "in-place" {
			return nil, errors.New("use --baseline-lock only with --deployment in-place")
		}
		if command == "relais select" {
			return r.selectVersions(ctx, o)
		}
		return r.plan(ctx, o)
	}
	return nil, errors.New("unknown subcommand")
}

func privateDirectory(dir, purpose string) (*os.Root, error) {
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, errors.New("choose a private directory for " + purpose)
	}
	return openPrivateDirectory(dir, purpose)
}

func privateToCaller(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == os.Geteuid() && info.Mode().Perm()&0077 == 0
}

func openPrivateDirectory(dir, purpose string) (*os.Root, error) {
	bad := errors.New("choose a private directory for " + purpose)
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, bad
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, bad
	}
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(info, opened) || !privateToCaller(opened) {
		root.Close()
		return nil, bad
	}
	return root, nil
}

func (r Runner) verify(ctx context.Context, o options) (sas.Verified, error) {
	trust, err := read(o["trust"], 8192, false)
	if err != nil {
		return sas.Verified{}, errors.New("cannot read the trusted public key")
	}
	pub, err := sas.PublicKey(trust)
	if err != nil {
		return sas.Verified{}, err
	}
	if o["feed"] != "" {
		return r.fromFeed(ctx, o, pub)
	}
	raw, err := read(o["bundle"], sas.MaxDocument, false)
	if err != nil {
		return sas.Verified{}, fmt.Errorf("cannot read signed observations: %w", err)
	}
	return sas.Verify(raw, pub, runtime.GOOS+"/"+runtime.GOARCH, r.Origin.Clock(), r.Origin.Public)
}
