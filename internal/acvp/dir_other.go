//go:build !linux

package acvp

import "os"

type suiteDir struct{ *os.Root }

func openDirectory(path string) (*suiteDir, error) {
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	return &suiteDir{root}, nil
}

func (d *suiteDir) Stat() (os.FileInfo, error) {
	return d.Root.Stat(".")
}
