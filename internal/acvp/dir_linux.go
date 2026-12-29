package acvp

import (
	"os"
	"path/filepath"
	"runtime"
	"syscall"
)

type suiteDir struct{ *os.File }

func openDirectory(path string) (*suiteDir, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	return &suiteDir{f}, nil
}

// Only fixed basenames reach openat. Reject a symlink swap at open time
// and avoid blocking if a regular file was replaced with a FIFO.
func (d *suiteDir) Open(name string) (*os.File, error) {
	const flags = syscall.O_RDONLY | syscall.O_CLOEXEC | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_NOCTTY
	fd, err := syscall.Openat(int(d.Fd()), name, flags, 0)
	runtime.KeepAlive(d)
	path := filepath.Join(d.Name(), name)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}
