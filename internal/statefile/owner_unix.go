// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build unix

package statefile

import (
	"os"
	"syscall"
)

// openFlags prevents a swapped symlink or FIFO from redirecting or blocking the read.
const openFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

// permissionFix leads the error for a rejected record with its fix, followed by the path.
const permissionFix = "use a regular file owned by the running user with mode 0600 at"

// createRecord creates name exclusively with mode 0600, so it never replaces a record.
func createRecord(dir *os.Root, name string) (*os.File, error) {
	return dir.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
}

// validAccess requires the effective user to own the file and denies group and world
// writes. A private record must have mode 0600.
func validAccess(_ *os.File, info os.FileInfo, private bool) bool {
	return int(info.Sys().(*syscall.Stat_t).Uid) == os.Geteuid() && info.Mode().Perm()&0022 == 0 && (!private || info.Mode() == 0600)
}
