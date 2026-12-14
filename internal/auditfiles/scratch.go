package auditfiles

import (
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
)

type owned struct {
	name string
	info os.FileInfo
}

// Scratch owns the directories for one invocation. The parent requests a
// new directory with '+'. Closing the pipe releases everything, including
// allocations the parent did not finish reading. A request can never name
// a path to remove.
func Scratch(parent string, in io.Reader, out io.Writer) (err error) {
	if !filepath.IsAbs(parent) {
		return os.ErrInvalid
	}
	root, err := os.OpenRoot(parent)
	if err != nil {
		return err
	}
	defer root.Close()
	var dirs []owned
	defer func() {
		for _, d := range dirs {
			info, e := root.Lstat(d.name)
			if os.IsNotExist(e) {
				continue
			}
			if e == nil {
				if os.SameFile(info, d.info) {
					e = root.RemoveAll(d.name)
				} else {
					e = errors.New("scratch directory replaced")
				}
			}
			err = errors.Join(err, e)
		}
	}()
	if _, err = io.WriteString(out, "ready\x00"); err != nil {
		return err
	}
	var request [1]byte
	for {
		_, err = io.ReadFull(in, request[:])
		if err == io.EOF {
			return nil
		}
		if err != nil || request[0] != '+' {
			return os.ErrInvalid
		}
		name := "tmp." + rand.Text()
		if err = root.Mkdir(name, 0700); err != nil {
			return err
		}
		info, e := root.Lstat(name)
		if e != nil || !info.IsDir() {
			return os.ErrInvalid
		}
		dirs = append(dirs, owned{name, info})
		if _, err = io.WriteString(out, name+"\x00"); err != nil {
			return err
		}
	}
}
