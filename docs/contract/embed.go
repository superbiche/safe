// Package contract carries the same agent contract as the installed dispatcher.
package contract

import _ "embed"

//go:embed agent-contract.json
var document string

func JSON() string { return document }
