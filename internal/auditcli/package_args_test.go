package auditcli

import (
	"slices"
	"strings"
	"testing"
)

func TestPackageRoles(t *testing.T) {
	common := strings.Fields("--ecosystem --installer --npm-userconfig --npm-globalconfig --registry --project-dir")
	values := strings.Fields("--op --gate --dist-tag --evidence-progress")
	switches := strings.Fields("--json --evidence-only --batch --find-links-selected --python-isolated --uv-config-file-selected")
	for _, cmd := range []string{"package-audit", "effective-sources"} {
		check := func(args, want []string, message string) {
			t.Helper()
			roles, err := ParsePackageArgs(cmd, args)
			if !slices.Equal(roles, want) || (message == "") != (err == nil) || err != nil && err.Error() != message {
				t.Errorf("%s %q: %q, %v", cmd, args, roles, err)
			}
		}
		check(nil, nil, "")
		check([]string{"", "first", "spec", "end", "x\xff\n"}, []string{"spec", "spec", "spec", "spec", "spec"}, "")
		check([]string{"--"}, nil, "unknown "+cmd+" flag: --")
		for _, opt := range append(slices.Clone(common), values...) {
			if cmd == "effective-sources" && slices.Contains(values, opt) {
				check([]string{opt, "value"}, nil, "unknown effective-sources flag: "+opt)
				continue
			}
			check([]string{"one", opt, "--evidence-only", opt, "", "two"}, []string{"spec", opt, opt, "spec"}, "")
			msg := opt + " requires a value"
			if opt == "--evidence-progress" {
				msg = opt + " needs a file"
			}
			check([]string{"x", opt}, nil, msg)
		}
		for _, opt := range switches {
			if cmd == "effective-sources" {
				check([]string{opt}, nil, "unknown effective-sources flag: "+opt)
			} else {
				check([]string{opt, opt, "x"}, []string{opt, opt, "spec"}, "")
			}
		}
	}
	if _, err := ParsePackageArgs("unknown", nil); err == nil {
		t.Fatal("unknown verb accepted")
	}
}
