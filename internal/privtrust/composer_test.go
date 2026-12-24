package privtrust

import "testing"

func TestComposerHome(t *testing.T) {
	for address, want := range map[string]string{
		"https://api.github.com/repos/Acme/Shop/zipball/0123":                                "https://github.com/acme/shop",
		"https://github.com/acme/shop.git":                                                   "https://github.com/acme/shop",
		"git@github.com:Acme/shop.git":                                                       "https://github.com/acme/shop",
		"ssh://git@github.com:443/acme/shop.git":                                             "https://github.com/acme/shop",
		"https://gitlab.example.com/api/v4/projects/web%2Fshop/repository/archive.zip?sha=1": "https://gitlab.example.com/web/shop",
		"https://gitlab.com/api/v4/projects/12/repository/archive.zip?sha=1":                 "https://gitlab.com/api/v4/projects/12/repository/archive.zip",
		"https://bitbucket.org/acme/shop/get/0123.zip":                                       "https://bitbucket.org/acme/shop",
		"https://codeberg.org/api/v1/repos/acme/shop/archive/0123.zip":                       "https://codeberg.org/acme/shop",
		"https://packages.example.com/dist/acme-shop.zip?token=x":                            "https://packages.example.com/dist/acme-shop.zip",
		"http://github.com/acme/shop":                                                        "",
		"https://user:word@github.com/acme/shop":                                             "",
		"https://github.com/acme/shop#x":                                                     "",
		"git://github.com/acme/shop":                                                         "",
		"file:///srv/shop":                                                                   "",
		"../shop":                                                                            "",
		"/srv/shop":                                                                          "",
		"https://github.com\\@evil.example/acme":                                             "",
		"":                                                                                   "",
	} {
		if got := ComposerHome(address); got != want {
			t.Errorf("%s: %q, want %q", address, got, want)
		}
	}
}

func TestUnderComposerOrigin(t *testing.T) {
	for _, tc := range []struct {
		address, origin string
		want            bool
	}{
		{"https://api.github.com/repos/acme/shop/zipball/0123", "https://github.com/acme", true},
		{"https://api.github.com/repos/acme/shop/zipball/0123", "https://github.com/acme/shop", true},
		{"git@github.com:acme/shop.git", "https://github.com/acme", true},
		{"https://api.github.com/repos/acme-evil/shop/zipball/0123", "https://github.com/acme", false},
		{"https://packages.example.com/dist/a.zip", "https://packages.example.com", true},
		{"https://packages.example.com.evil.example/dist/a.zip", "https://packages.example.com", false},
		{"https://packages.example.com/dist/../../a.zip", "https://packages.example.com/dist", false},
		{"http://packages.example.com/dist/a.zip", "https://packages.example.com", false},
		{"https://gitlab.example.com/api/v4/projects/web%2Fshop/repository/archive.zip?sha=1", "https://gitlab.example.com/web", true},
		{"https://gitlab.example.com/api/v4/projects/other%2Fshop/repository/archive.zip?sha=1", "https://gitlab.example.com/web", false},
		{"https://gitlab.example.com/api/v4/projects/web%2F..%2Fother/repository/archive.zip?sha=1", "https://gitlab.example.com/web", false},
		{"", "https://packages.example.com", false},
	} {
		if got := UnderComposerOrigin(tc.address, tc.origin); got != tc.want {
			t.Errorf("%s under %s: %v", tc.address, tc.origin, got)
		}
	}
}

func TestComposerNamespaces(t *testing.T) {
	for ns, want := range map[string]bool{"acme/*": true, "acme/shop": true, "acme-web/shop.core": true, "acme": false, "*/*": false, "*": false,
		"acme/": false, "acme/s*": false, "Acme/shop": false, "@acme/*": false, "../shop": false, "acme/shop/x": false} {
		if got := ValidNamespace("composer", ns) == nil; got != want {
			t.Errorf("%q: %v", ns, got)
		}
	}
	if !NamespaceMatches("composer", "acme/*", "acme/shop") || NamespaceMatches("composer", "acme/*", "acme-evil/shop") || NamespaceMatches("composer", "acme/shop", "acme/shop-core") {
		t.Error("a namespace takes the wrong names")
	}
}
