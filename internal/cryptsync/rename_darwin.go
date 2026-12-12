package cryptsync

import "golang.org/x/sys/unix"

// renameNoReplace moves a file to a name that must not exist yet; the file
// system refuses atomically if it does.
func renameNoReplace(from, to string) error { return unix.RenamexNp(from, to, unix.RENAME_EXCL) }
