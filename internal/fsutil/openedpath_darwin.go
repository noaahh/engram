package fsutil

import (
	"bytes"
	"os"
	"syscall"
	"unsafe"
)

// OpenedPath returns the path the kernel has for an open file, which follows
// what was actually opened rather than what the path names now.
func OpenedPath(f *os.File) (string, error) {
	buf := make([]byte, 1024) // MAXPATHLEN
	if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), syscall.F_GETPATH, uintptr(unsafe.Pointer(&buf[0]))); errno != 0 {
		return "", &os.PathError{Op: "fcntl F_GETPATH", Path: f.Name(), Err: errno}
	}
	if i := bytes.IndexByte(buf, 0); i >= 0 {
		buf = buf[:i]
	}
	return string(buf), nil
}
