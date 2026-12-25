//go:build linux

package gate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A package can be named by an address that holds a password. Neither what
// the gate says nor its log may repeat it.
func TestACredentialOfASpecIsNeverShown(t *testing.T) {
	const secret = "SYNTHETIC-PASSWORD"
	for _, status := range []string{"30", "20", "10", "11", "1"} {
		m := newMachine(t)
		m.file("status", status+"\n")
		g := newGate(m.root)
		said, err := os.Create(filepath.Join(t.TempDir(), "said"))
		if err != nil {
			t.Fatal(err)
		}
		g.Host.Stdout, g.Host.Stderr = said, said
		if code := g.pythonGate(uvToolInstall, uvToolInstall, false, []string{"https://someone:" + secret + "@example.invalid/tool.whl"}); code == 0 {
			t.Fatalf("auditor status %s: the command went on", status)
		}
		said.Close()
		shown, err := os.ReadFile(said.Name())
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(shown), secret) || !strings.Contains(string(shown), "example.invalid/tool.whl") {
			t.Errorf("auditor status %s: %s", status, shown)
		}
		err = filepath.WalkDir(g.Host.Roots.Data, func(path string, entry os.DirEntry, err error) error {
			if err == nil && entry.Type().IsRegular() {
				if held, _ := os.ReadFile(path); strings.Contains(string(held), secret) {
					t.Errorf("auditor status %s: %s holds the password", status, path)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
