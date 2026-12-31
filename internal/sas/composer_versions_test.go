package sas

import "testing"

func TestComposerReleaseSpellingSurvivesWatchSignAndBind(t *testing.T) {
	pub, priv := testKey(t)
	for _, version := range []string{"2.0", "v2.0", "2.0.0.1", "1.0.0-RC1"} {
		t.Run(version, func(t *testing.T) {
			w := Watch{SchemaVersion: 1, Platform: platform, Ecosystem: "composer", Public: []Target{{Name: "psr/http-message", Version: version}}}
			o := testOrigin()
			s, err := o.Collect(t.Context(), w)
			if err != nil {
				t.Fatal(err)
			}
			if a := s.Results[0].Artifact; a == nil || a.Version != version {
				t.Fatal("version dropped or changed", a)
			}
			raw, err := Sign(s, w, priv, instant, allowed)
			if err != nil {
				t.Fatal(err)
			}
			v, err := Verify(raw, pub, platform, instant, allowed)
			if err != nil {
				t.Fatal(err)
			}
			a := *s.Results[0].Artifact
			binding, err := v.Bind(lock(a), lock(a), instant, "", noBlock)
			if err != nil || len(binding.Evidence.Identities) != 1 || binding.Evidence.Identities[0].Version != version {
				t.Fatal("exact release not bound", err)
			}
		})
	}
	for _, version := range []string{"dev-main", "v2.x-dev", "2.*", "2.0.x", "^2.0", ">=2.0", "2026.1.1.1.0", "2/0"} {
		if validVersion("composer", version) {
			t.Errorf("accepted a non-release %s", version)
		}
	}
	if validVersion("npm", "2.0") {
		t.Error("Composer rules leaked into npm")
	}
}
