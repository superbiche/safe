package cidelta

import (
	"strings"
	"testing"
)

func TestLocalComposerOccurrencesKeepTheWholeGraph(t *testing.T) {
	const remote = `{"name":"acme/pkg","version":"2.0.0","dist":{"type":"zip","url":"https://api.github.com/repos/acme/pkg/zipball/abc","reference":"abc"}}`
	const meta = `{"name":"acme/meta","version":"1.0","type":"metapackage"}`
	const local = `{"name":"acme/local","version":"dev-main","dist":{"type":"path","url":"../lib"}}`
	raw := []byte(`{"packages":[` + remote + `,` + local + `],"packages-dev":[` + meta + `]}`)
	entries, err := ComposerOccurrences(raw)
	if err != nil || len(entries) != 3 {
		t.Fatal(entries, err)
	}
	want := map[string]string{"acme/pkg": "", "acme/local": "unsupported_composer_path_source", "acme/meta": "unsupported_composer_metapackage"}
	for _, item := range entries {
		if reason, ok := want[item.Name]; !ok || reason != item.Gap || item.Dev != (item.Name == "acme/meta") || item.Name == "acme/local" && item.Source != "" {
			t.Fatal(item)
		}
		delete(want, item.Name)
	}
	for _, fn := range []func([]byte, string) ([]Archive, error){Archives, DraftArchives} {
		if _, err := fn(raw, EcosystemComposer); err == nil {
			t.Fatal("full inventory accepted mixed sources")
		}
	}
	if _, err := ComposerOccurrences([]byte(strings.Replace(string(raw), meta, remote, 1))); err == nil {
		t.Fatal("duplicate package")
	}
	if _, err := ComposerOccurrences(append(raw, raw...)); err == nil {
		t.Fatal("trailing data")
	}
}
