package auditmachine

import (
	"os"
	"path/filepath"

	"github.com/superbiche/safe/internal/jsonfile"
)

const defaultMachines = `{
  "machines": {
    "local": { "type": "local" }
  }
}
`

// InitStores creates only missing state. Existing configuration and history
// belong to the operator. Only the derived tool cache is ever repaired.
func InitStores(config, data string, withTools bool) (cacheFailure bool, err error) {
	if !filepath.IsAbs(config) || !filepath.IsAbs(data) {
		return false, os.ErrInvalid
	}
	for _, dir := range []string{config, data + "/results", data + "/sbom", data + "/checks", data + "/ioc/catalogs", data + "/tool-bundles"} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return false, err
		}
	}
	if err := jsonfile.Seed(config+"/machines.json", defaultMachines); err != nil {
		return false, err
	}
	if err := jsonfile.Seed(data+"/host-allow-log.jsonl", ""); err != nil {
		return false, err
	}
	if withTools {
		err = Ensure(config + "/tools.json")
		return err != nil, err
	}
	return false, nil
}
