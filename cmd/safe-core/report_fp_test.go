package main

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/roots"
)

func TestReportFPArguments(t *testing.T) {
	for _, args := range [][]string{nil, {"--source"}, {"--ecosystem", "--stdout", "demo"}, {"a", "b"}, {"--gate"}, {"demo\nbad"}, {"https://example.invalid"}} {
		var out, diagnostic bytes.Buffer
		if code := reportFP(args, &out, &diagnostic); code != 2 || out.Len() != 0 || diagnostic.Len() == 0 {
			t.Fatal(args, code)
		}
	}
	opt, ok := fpArgs([]string{"--source", "test", "demo@1", "--ecosystem", "npm", "--stdout"})
	if !ok || opt != (fpOptions{"demo@1", "npm", "test", true}) {
		t.Fatal(opt)
	}
}

func TestReportFPDelivery(t *testing.T) {
	t.Setenv("FIBERY_API_BASE_URL", "https://example.invalid")
	t.Setenv("FIBERY_ROUTE_TOKEN", "fixture")
	r := roots.Roots{Home: t.TempDir(), Cache: t.TempDir()}
	dir := r.Home + "/.local/bin"
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	note := strings.Repeat("x", 160000) + "\n"
	const url = "https://superbiche.fibery.io/Superbiche/Tasks/42"
	for _, tc := range []struct {
		script string
		code   int
		want   string
	}{
		{"", 0, note},
		{`echo '{"url":"` + url + `"}'`, 0, url + "\n"},
		{`echo '{"url":"` + url + `"}'; exit 3`, 1, note},
		{`echo '{"url":"` + url + `","url":"` + url + `"}'`, 1, note},
		{`echo '{"url":"https://example.invalid"}'`, 1, note},
	} {
		if tc.script != "" {
			script := "#!/bin/sh\n[ -d \"$TMPDIR\" ] || exit 4\ncat > body\necho private-marker >&2\n" + tc.script + "\n"
			if err := os.WriteFile(dir+"/liaison", []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
		}
		var out, diagnostic bytes.Buffer
		code := deliverFP(context.Background(), r, fpOptions{spec: "demo"}, note, &out, &diagnostic)
		if code != tc.code || out.String() != tc.want || strings.Contains(diagnostic.String(), "private-marker") {
			t.Fatal(code, out.Len())
		}
		if tc.script != "" {
			got, err := os.ReadFile(r.Home + "/body")
			if err != nil || string(got) != note {
				t.Fatal("incomplete body", err)
			}
			if err := os.Remove(r.Home + "/body"); err != nil {
				t.Fatal(err)
			}
		}
	}

	if err := os.WriteFile(dir+"/liaison", []byte("#!/bin/sh\nsleep 30 &\nwait\n"), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	var out, diagnostic bytes.Buffer
	rc := deliverFP(ctx, r, fpOptions{spec: "demo"}, note, &out, &diagnostic)
	if rc != 1 || ctx.Err() != context.DeadlineExceeded || out.String() != note || !strings.Contains(diagnostic.String(), "unconfirmed") {
		t.Fatal(rc, ctx.Err())
	}
}
