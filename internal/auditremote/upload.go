package auditremote

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Use the remote temporary filesystem. Only accept the expected absolute
// mktemp result, including the generated basename, for scp and cleanup.
const allocate = `base="${TMPDIR:-/tmp}"; mktemp -d "${base%/}/safe-audit.XXXXXXXXXXXX"`

var temporary = regexp.MustCompile(`^(/[A-Za-z0-9._-]+)*/safe-audit\.[A-Za-z0-9]{12}\n$`)

type reply struct {
	strings.Builder
	overflow bool
}

var errOversized = errors.New("oversized temporary path")

func (r *reply) Write(b []byte) (int, error) {
	if r.Len()+len(b) > 4096 {
		r.overflow = true
		return 0, errOversized
	}
	return r.Builder.Write(b)
}

func (c client) upload(ctx context.Context, source string, bundle bool, use func(string) error) error {
	if source == "" {
		return errors.New("missing upload")
	}
	// A colon in a local relative path must remain a filename for scp.
	if !filepath.IsAbs(source) {
		source = "./" + source
	}
	var name reply
	err := c.ssh(ctx, false, allocate, nil, &name)
	// The writer limit can also give the sender SIGPIPE. Do not treat
	// that as an operator interrupt or use any prefix as a cleanup path.
	if name.overflow {
		return errOversized
	}
	dir := strings.TrimSuffix(name.String(), "\n")
	if !temporary.MatchString(name.String()) || path.Clean(dir) != dir {
		if err != nil {
			return err
		}
		return errors.New("invalid temporary path")
	}
	defer func() {
		// The upload context may already be canceled. Bound the one cleanup
		// attempt and never replace the transfer's exit status with its result.
		cleanup, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if c.ssh(cleanup, false, "rm -rf -- "+quote(dir), nil, io.Discard) != nil {
			fmt.Fprintln(c.stderr, "safe-core: remote temporary directory cleanup failed")
		}
	}()
	if err != nil {
		return err
	}
	dest := dir + "/scanners.tar.gz"
	if !bundle {
		dest = dir + "/syft"
	}
	if err = c.run(ctx, "scp", false, nil, io.Discard, source, c.host+":"+dest); err != nil {
		return err
	}
	return use(dir)
}

func installCommand(dir string) string {
	return `mkdir -p "$HOME/.local/bin" && tar -xzf ` + quote(dir+"/scanners.tar.gz") + ` -C "$HOME/.local/bin" --strip-components=1 bin/osv-scanner bin/syft bin/grype && chmod 0755 "$HOME/.local/bin/osv-scanner" "$HOME/.local/bin/syft" "$HOME/.local/bin/grype"`
}
