package cryptsync

import "golang.org/x/sys/unix"

// renameNoReplace moves a file to a name that must not exist yet; the file
// system refuses atomically if it does.
func renameNoReplace(from, to string) error {
	return unix.Renameat2(unix.AT_FDCWD, from, unix.AT_FDCWD, to, unix.RENAME_NOREPLACE)
}
