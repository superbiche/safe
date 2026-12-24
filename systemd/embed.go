// Package systemd carries the user units that safe installs.
package systemd

import "embed"

//go:embed *.service *.timer
var units embed.FS

// Unit is the text of a unit by its file name.
func Unit(name string) string {
	text, err := units.ReadFile(name)
	if err != nil {
		panic(err) // the names are those of the files above
	}
	return string(text)
}
