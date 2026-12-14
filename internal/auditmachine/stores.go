package auditmachine

import (
	"errors"
	"io"
	"os"
	"path/filepath"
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
	if err := seed(config+"/machines.json", defaultMachines); err != nil {
		return false, err
	}
	if err := seed(data+"/host-allow-log.jsonl", ""); err != nil {
		return false, err
	}
	if withTools {
		err = Ensure(config + "/tools.json")
		return err != nil, err
	}
	return false, nil
}

// Publish a complete seed without replacing a concurrent writer. Staging
// and linking in the destination directory also prevents a reader seeing a
// partially written machines.json. A configured symlink to a file is valid.
func seed(name, contents string) error {
	check := func() error {
		info, err := os.Stat(name)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return os.ErrInvalid
		}
		return nil
	}
	if err := check(); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	parent, _ := filepath.Split(name)
	f, err := os.CreateTemp(parent, ".safe-seed-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = io.WriteString(f, contents)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Link(f.Name(), name); errors.Is(err, os.ErrExist) {
		return check()
	}
	return err
}
