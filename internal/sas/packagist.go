package sas

import (
	"context"
	"errors"
	"slices"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/sas/packagist"
)

// All versions of a name share one public advisory response. Preserve
// the collector's priority order and the results of independent scanners.
func (o Origin) packagistChecks(ctx context.Context, batch []cidelta.IdentityReading, signals []cidelta.SignalReadings) error {
	grouped := make(map[string][]int)
	var names []string
	for i, id := range batch {
		if _, ok := grouped[id.Name]; !ok {
			if !o.Public(cidelta.EcosystemComposer, id.Name) {
				return errors.New("unapproved Packagist name")
			}
			names = append(names, id.Name)
		}
		grouped[id.Name] = append(grouped[id.Name], i)
		signals[i].Packagist = &cidelta.AdvisorySignal{Status: cidelta.CoverageMissing, Reason: "packagist_unavailable", Advisories: []cidelta.AdvisoryHit{}}
	}
	// Even at the maximum Composer name length, the query fits in 4 KiB.
	for group := range slices.Chunk(names, 16) {
		if ctx.Err() != nil {
			break
		}
		raw, err := o.Packagist(ctx, group)
		if err != nil {
			break
		}
		for _, name := range group {
			for _, idx := range grouped[name] {
				if ctx.Err() != nil {
					return nil
				}
				reading := packagist.Read(raw, name, batch[idx].Version)
				signals[idx].Packagist = &reading
			}
		}
	}
	return nil
}
