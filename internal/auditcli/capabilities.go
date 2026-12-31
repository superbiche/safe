package auditcli

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"
)

//go:embed capabilities.txt
var capabilityNames string

// Both output formats keep declaration order. A map would sort its keys
// when encoded, changing the order used by existing CLI consumers.
type features []string

func (f features) MarshalJSON() ([]byte, error) {
	var b strings.Builder
	b.WriteByte('{')
	for i, name := range f {
		if i > 0 {
			b.WriteByte(',')
		}
		key, err := json.Marshal(name)
		if err != nil {
			return nil, err
		}
		b.Write(key)
		b.WriteString(":true")
	}
	b.WriteByte('}')
	return []byte(b.String()), nil
}

type groups struct {
	Top    features `json:"top_level"`
	IOC    features `json:"ioc"`
	Setup  features `json:"setup"`
	Sas    features `json:"sas"`
	Relais features `json:"relais"`
}

func Capabilities(version string, asJSON bool) string {
	const command = "safe audit capabilities"
	names := features(strings.Fields(capabilityNames))
	var g groups
	for _, name := range names {
		group, short, _ := strings.Cut(name, ".")
		switch {
		case group == "ioc":
			g.IOC = append(g.IOC, short)
		case group == "setup":
			g.Setup = append(g.Setup, short)
		case group == "sas" && short != "":
			g.Sas = append(g.Sas, short)
		case group == "relais" && short != "":
			g.Relais = append(g.Relais, short)
		default:
			g.Top = append(g.Top, name)
		}
	}
	var b strings.Builder
	if asJSON {
		payload := struct {
			Command      string   `json:"command"`
			Version      string   `json:"version"`
			Capabilities features `json:"capabilities"`
			Versions     struct{} `json:"versions"`
			Groups       groups   `json:"groups"`
		}{command, version, names, struct{}{}, g}
		enc := json.NewEncoder(&b)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		if enc.Encode(payload) != nil {
			return ""
		}
	} else {
		fmt.Fprintf(&b, "safe audit %s\ncommand: %s\n\n", version, command)
		group := func(name string, items features) {
			fmt.Fprintln(&b, name+":")
			for _, item := range items {
				fmt.Fprintln(&b, "  -", item)
			}
			b.WriteByte('\n')
		}
		group("top_level", g.Top)
		group("ioc", g.IOC)
		group("setup", g.Setup)
		group("sas", g.Sas)
		group("relais", g.Relais)
	}
	return b.String()
}
