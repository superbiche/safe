package projectlane

import "github.com/superbiche/safe/internal/privtrust"

// Registries are the registries of the npm world that a manager has in effect:
// the default one, and one for each scope that has its own, by "@scope".
type Registries struct {
	Default string
	Scoped  map[string]string
}

// Of is the registry a package comes from.
func (r Registries) Of(name string) string {
	registry, _ := pickRegistry(r.config(), name)
	return registry
}

func (r Registries) config() map[string]any {
	config := map[string]any{"registry": r.Default}
	for scope, registry := range r.Scoped {
		config[scope+":registry"] = registry
	}
	return config
}

// CheckRegistries holds the registries of a manager to the rules Admit applies
// to npm's: a name or a scope the operator registered as private comes from its
// registered origin (Exit is then set), and every other name from the public
// registry. tool is the manager's name in the messages.
func CheckRegistries(tool string, registries Registries, names []string, private *privtrust.View) (refusals []Refusal) {
	set := map[string]struct{}{}
	for _, name := range names {
		set[name] = struct{}{}
	}
	checkRegistries(tool, registries.config(), set, private, func(where, text, reason string, exit int) {
		refusals = append(refusals, Refusal{Where: where, Text: text, Reason: reason, Route: RouteRefuse, Exit: exit})
	})
	return refusals
}
