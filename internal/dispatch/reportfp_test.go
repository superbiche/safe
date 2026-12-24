package dispatch

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func TestReportFPArguments(t *testing.T) {
	for _, args := range [][]string{nil, {"--source"}, {"--ecosystem", "--stdout", "demo"}, {"a", "b"}, {"--gate"}, {"demo\nbad"}, {"https://example.invalid"}} {
		h, out, diagnostic := testHost(t)
		if code := ReportFP(h, args); code != 2 || out() != "" || diagnostic() == "" {
			t.Fatal(args, code)
		}
	}
	opt, ok := fpArgs([]string{"--source", "test", "demo@1", "--ecosystem", "npm", "--stdout"})
	if !ok || opt != (fpOptions{"demo@1", "npm", "test", true}) {
		t.Fatal(opt)
	}
}

func TestReportFPDelivery(t *testing.T) {
	api := tracker{"https://example.invalid", "fixture"}
	first, _, _ := testHost(t)
	r := first.Roots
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
		h, out, diagnostic := testHost(t)
		h.Roots = r
		code := deliverFP(context.Background(), h, api, fpOptions{spec: "demo"}, note)
		if code != tc.code || out() != tc.want || strings.Contains(diagnostic(), "private-marker") {
			t.Fatal(code, len(out()))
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
	h, out, diagnostic := testHost(t)
	h.Roots = r
	rc := deliverFP(ctx, h, api, fpOptions{spec: "demo"}, note)
	if rc != 1 || ctx.Err() != context.DeadlineExceeded || out() != note || !strings.Contains(diagnostic(), "unconfirmed") {
		t.Fatal(rc, ctx.Err())
	}
}
