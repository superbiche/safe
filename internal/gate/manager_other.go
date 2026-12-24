//go:build !linux

package gate

import (
	"errors"
	"os"
)

func managerPath(path string) (string, *os.File, error) { return path, nil, nil }

func (*Gate) keepInput() ([]byte, error) { return nil, errors.ErrUnsupported }

func keepOnExec(*os.File) error { return nil }
