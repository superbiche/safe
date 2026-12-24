//go:build !linux

package gate

import "os"

func managerPath(path string) (string, *os.File, error) { return path, nil, nil }

func keepOnExec(*os.File) error { return nil }
