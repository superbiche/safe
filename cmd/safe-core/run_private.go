package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runcli"
	"github.com/superbiche/safe/internal/runconfig"
)

func privateStores(r roots.Roots) privtrust.Stores {
	dir := r.Config + "/run/"
	return privtrust.Stores{Policy: dir + "private-registries.json", FollowState: dir + "private-follow-state.json", Config: dir + "config.json"}
}

func listPrivate(r roots.Roots, asJSON bool, out, stderr io.Writer) int {
	view, err := privtrust.ManagementView(privateStores(r))
	if err != nil {
		fmt.Fprintln(stderr, runError+"cannot list private registries; check the local policy, follower ledger and follow.signers")
		return 1
	}
	list := view.List()
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetEscapeHTML(false)
		if enc.Encode(list) != nil {
			return 1
		}
		return 0
	}
	if len(list.Registries) == 0 {
		fmt.Fprintln(stderr, runInfo+"no private registries")
	}
	for _, row := range list.Registries {
		label := row.Source.Kind
		if row.Source.Host != "" {
			label += " (" + row.Source.Host + ")"
		}
		if _, err := fmt.Fprintf(out, "%s\t%s\t%s\t%s\t%s\n", label, row.ID, row.Ecosystem, row.Origin, strings.Join(row.Namespace, ",")); err != nil {
			return 1
		}
	}
	for _, conflict := range list.Conflicts {
		fmt.Fprintln(stderr, "CONFLICT: "+conflict)
	}
	if len(list.Conflicts) > 0 {
		return 1
	}
	return 0
}

func privateEdit(verb string) bool {
	return verb == "add" || verb == "remove" || verb == "forget-origin"
}

func changePrivate(r roots.Roots, verb string, args []string, init bool, stdin io.Reader, stderr io.Writer) int {
	if !operatorTerminal(stdin, os.Getenv) {
		action := verb + " " + args[0]
		if verb == "add" {
			action += " ..."
		}
		fmt.Fprintln(stderr, runError+"BLOCKED: private-registry "+action+" requires an interactive operator terminal")
		fmt.Fprintln(stderr, runError+"  ask the operator to run: safe run private-registry "+action)
		fmt.Fprintln(stderr, runError+"  agent contract: safe explain")
		return 102
	}
	return editPrivate(r, verb, args, init, stderr)
}

func registryOptions(words []string) (privtrust.Registry, error) {
	var reg privtrust.Registry
	roles, ok := runcli.TrustOptions("private-registry:add", words)
	if !ok {
		return reg, fmt.Errorf("expected --ecosystem, --origin, --namespace or --owner and a value")
	}
	for i, role := range roles {
		value := words[2*i+1]
		switch role {
		case "--ecosystem":
			reg.Ecosystem = value
		case "--namespace":
			reg.Namespace = append(reg.Namespace, value)
		case "--origin":
			reg.Origin = value
		case "--owner":
			reg.Owner = value
		}
	}
	switch reg.Ecosystem {
	case "npm", "bun":
		reg.Ecosystem = "npm"
	case "go", "golang":
		reg.Ecosystem = "go"
	case "py", "python", "pip", "pypi", "uv", "pipx":
		reg.Ecosystem = "python"
	default:
		return reg, fmt.Errorf("--ecosystem must be npm, go or python")
	}
	if reg.Origin == "" {
		return reg, fmt.Errorf("--origin is required")
	}
	if len(reg.Namespace) == 0 {
		return reg, fmt.Errorf("--namespace is required")
	}
	zone, err := systemZone()
	if err != nil {
		return reg, fmt.Errorf("cannot date the registry entry")
	}
	reg.Added = time.Now().In(zone).Format(time.DateOnly)
	return reg, nil
}

// Only add initializes the runner. A local removal must remain possible
// even when the follower ledger or signer configuration needs repair.
func editPrivate(r roots.Roots, verb string, args []string, init bool, stderr io.Writer) int {
	stores := privateStores(r)
	id := args[0]
	var event, detail, notice string
	var err error
	switch verb {
	case "add":
		var reg privtrust.Registry
		reg, err = registryOptions(args[1:])
		if err != nil {
			break
		}
		if init && runconfig.Init(r.Config+"/run", r.Data+"/run") != nil {
			fmt.Fprintln(stderr, runError+"cannot initialize runner stores; check "+r.Config+"/run and "+r.Data+"/run")
			return 1
		}
		reg, err = privtrust.AddRegistry(stores, id, reg)
		if err != nil {
			break
		}
		event = "PRIVATE_REGISTRY_ADDED"
		detail = "ecosystem=" + reg.Ecosystem + " origin=" + reg.Origin + " namespace=" + strings.Join(reg.Namespace, ",")
		notice = "added private registry " + id + ": " + reg.Ecosystem + " " + reg.Origin + " namespace " + strings.Join(reg.Namespace, ", ")
	case "remove":
		if !privtrust.ValidRegistryID(id) {
			err = fmt.Errorf("invalid local registry id")
			break
		}
		err = privtrust.RemoveRegistry(stores, id)
		event = "PRIVATE_REGISTRY_REMOVED"
		notice = "removed private registry " + id
	case "forget-origin":
		if !privtrust.ValidHost(id) {
			err = fmt.Errorf("invalid origin hostname")
			break
		}
		var found bool
		found, err = privtrust.ForgetOrigin(stores.FollowState, id)
		if err == nil && !found {
			err = fmt.Errorf("no followed origin %s", id)
		}
		event = "PRIVATE_ORIGIN_FORGOTTEN"
		notice = "forgot the private-registry statement followed from " + id + " (a still-present signed file is accepted again on the next follow unless its signer is removed)"
		id = "follow:" + id
	default:
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, runError+reportError(err))
		return 1
	}
	if !logTrustEvent(r, "private-registry", id, event, detail, true, stderr) {
		fmt.Fprintln(stderr, runError+"private registry change already committed; inspect the store and audit log before retrying")
		return 1
	}
	fmt.Fprintln(stderr, runInfo+notice)
	if verb == "add" {
		fmt.Fprintln(stderr, runInfo+"installs of that namespace fetched from this origin are now trusted without public audit, and any other source for it is blocked; package-manager credentials stay in the manager's own config (npm .npmrc, go GOAUTH/netrc, pip netrc)")
	}
	return 0
}

// The shell signs only after checking the edit receipt. For the direct
// command, either kind of existing local statement identifies an origin.
func refreshPrivateExport(r roots.Roots, stderr io.Writer, sign func() int) {
	file := r.Config + "/run/config.json"
	cfg, err := runconfig.Read(file)
	enabled, settingErr := cfg.Setting("auto-export")
	if err != nil || settingErr != nil {
		fmt.Fprintln(stderr, runWarning+"could not read follow.auto_export; check "+file+" and refresh the signed export manually")
		return
	}
	host, err := shortHost()
	if enabled != "true" || err != nil || !privtrust.ValidHost(host) {
		return
	}
	for _, prefix := range []string{"host-allow", "private-registries"} {
		info, err := os.Stat(r.Home + "/Sync/state/safe/" + prefix + "." + host + ".json")
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		fmt.Fprintln(stderr, runInfo+"republishing the signed private-registry statement for followers")
		if sign() != 0 {
			fmt.Fprintln(stderr, runWarning+"private-registry trust changed; inspect the statement, signature and audit log before retrying: safe run private-registry export --sign")
		}
		return
	}
}
