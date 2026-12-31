package maintenance

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/superbiche/safe/internal/sas"
)

func TestDeadlineYieldsSignablePartialReport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := setup(t)
		elapsed := time.Now()
		e.runner.Origin.Clock = func() time.Time { return e.now.Add(time.Since(elapsed)) }
		lookup := e.runner.Origin.Lookup
		e.runner.Origin.Lookup = func(ctx context.Context, eco string, r sas.Target, now time.Time) (sas.Artifact, error) {
			if r.Name == "missing" {
				<-ctx.Done()
				return sas.Artifact{}, ctx.Err()
			}
			return lookup(ctx, eco, r, now)
		}
		// Collect, sign and verify the four healthy releases beside a stalled one.
		e.collect()
		if time.Since(elapsed) > 15*time.Minute {
			t.Fatal("collection exceeded its budget")
		}
	})
}
