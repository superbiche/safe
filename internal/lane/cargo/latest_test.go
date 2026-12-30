//go:build linux

package cargo

import (
	"testing"

	"github.com/superbiche/safe/internal/tomlread"
)

func TestManifestHasCrate(t *testing.T) {
	raw := []byte(`
[package]
name = "demo"
version = "0.1.0"

[dependencies]
acme-base = "^1.0"
aliased = { package = "real_crate", version = "2.0" }

[dev-dependencies]
test_helper = "0.3"

[build-dependencies]
cc = "1"

[workspace.dependencies]
shared-lib = "1.2"

[target.'cfg(unix)'.dependencies]
libc = "0.2"
`)
	doc, err := tomlread.Parse(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	for _, want := range []string{"acme-base", "acme_base", "ACME-BASE", "real-crate", "real_crate", "test-helper", "cc", "shared_lib", "libc"} {
		if !manifestHasCrate(doc, want) {
			t.Errorf("manifestHasCrate(%q) = false, want true", want)
		}
	}
	for _, absent := range []string{"other-crate", "demo"} {
		if manifestHasCrate(doc, absent) {
			t.Errorf("manifestHasCrate(%q) = true, want false", absent)
		}
	}
}
