//go:build !darwin && !linux

package fsutil

import (
	"errors"
	"os"
)

// OpenedPath is not available on this platform.
func OpenedPath(f *os.File) (string, error) {
	return "", errors.New("cannot tell where an open file lives on this platform")
}
