//go:build !darwin && !linux

package cryptsync

import "errors"

func renameNoReplace(from, to string) error {
	return errors.New("this system offers no exclusive rename")
}
