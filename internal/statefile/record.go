// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package statefile stores first-use credentials and trust records beside the state file.
package statefile

import (
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"
)

// IsUnsafeRecord reports whether the error already names the record and its required permissions.
func IsUnsafeRecord(err error) bool {
	e, ok := errors.AsType[*os.PathError](err)
	return ok && e.Op == permissionFix
}

// ReadOrCreate returns up to limit bytes of the record at path, publishing initial if
// none exists. It never replaces a record, so concurrent creators read the same one.
// A hard link publishes the record whole, and an exclusive create stands in where links
// fail. The record must be a regular file that the current user owns and others cannot
// write, and on Unix a private record needs mode 0600. Callers validate the contents.
func ReadOrCreate(path, initial string, limit int64, private bool) ([]byte, error) {
	dir, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	name := filepath.Base(path)
	invalid := &os.PathError{Op: permissionFix, Path: path, Err: os.ErrPermission}
	entry, err := dir.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		stage := ".uniblue-" + rand.Text() + ".tmp"
		writeNew := func(name string) error {
			f, err := createRecord(dir, name)
			if err != nil {
				return err
			}
			info, err := f.Stat()
			if err == nil && !validAccess(f, info, private) {
				err = invalid
			}
			if err == nil {
				_, err = f.WriteString(initial)
			}
			if err == nil {
				err = f.Sync()
			}
			err = errors.Join(err, f.Close())
			if err != nil && info != nil {
				if entry, statErr := dir.Lstat(name); statErr == nil && os.SameFile(info, entry) {
					dir.Remove(name)
				}
			}
			return err
		}
		if err := writeNew(stage); err != nil {
			return nil, err
		}
		defer dir.Remove(stage)
		if err := dir.Link(stage, name); err != nil && !errors.Is(err, os.ErrExist) {
			if err := writeNew(name); err != nil && !errors.Is(err, os.ErrExist) {
				return nil, err
			}
		}
		entry, err = dir.Lstat(name)
	}
	if err != nil {
		return nil, err
	}
	if !entry.Mode().IsRegular() {
		return nil, invalid
	}
	f, err := dir.OpenFile(name, os.O_RDONLY|openFlags, 0)
	if errors.Is(err, os.ErrPermission) {
		return nil, invalid
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(entry, info) || !validAccess(f, info, private) {
		return nil, invalid
	}
	// Without hard links, a concurrent creator's record is briefly empty, so wait up to 310ms
	for i := 0; info.Size() == 0 && i < 5; i++ {
		time.Sleep(10 * time.Millisecond << i)
		info, err = f.Stat()
		if err != nil {
			return nil, err
		}
	}
	return io.ReadAll(io.LimitReader(f, limit))
}
