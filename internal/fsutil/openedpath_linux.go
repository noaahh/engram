package fsutil

import (
	"os"
	"strconv"
)

// OpenedPath returns the path the kernel has for an open file, which follows
// what was actually opened rather than what the path names now.
func OpenedPath(f *os.File) (string, error) {
	return os.Readlink("/proc/self/fd/" + strconv.Itoa(int(f.Fd())))
}
