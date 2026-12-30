// Package jsonfile stores small pieces of state, some of which are secret.
package jsonfile

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Read decodes a file. If it doesn't exist, the error matches [os.ErrNotExist].
func Read(path string, value any) error {
	text, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(text, value); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// Write replaces a file, or creates it. Only its owner can read it. After a crash there is
// either the old content or the new one. Once Write has returned, it is the new one, even if the
// power fails.
func Write(path string, value any) error {
	text, err := json.MarshalIndent(value, "", "\t")
	if err != nil {
		return err
	}
	return WriteText(path, append(text, '\n'))
}

// WriteText does the same with something else than JSON.
func WriteText(path string, text []byte) error {
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	_, err = file.Write(text)
	err = errors.Join(err, file.Sync(), file.Close())
	if err == nil {
		err = os.Rename(file.Name(), path)
	}
	if err != nil {
		return errors.Join(err, os.Remove(file.Name()))
	}
	return syncDir(dir)
}

// syncDir makes sure that the names of the files in a directory survive a power failure.
func syncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

// Lock makes sure that only one process at a time works with some files. The lock is a file
// of its own, because Write replaces the others. If another process has it, Lock fails at
// once. The system releases the lock when the process ends, however that happens.
//
// Nothing in this package follows a link at the end of a path to write somewhere else. That matters
// when root works in the directory of a less privileged user.
func Lock(path string) (unlock func(), err error) {
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		file.Close()
		return nil, fmt.Errorf("%s is in use by another process: %w", path, err)
	}
	return func() { file.Close() }, nil
}
