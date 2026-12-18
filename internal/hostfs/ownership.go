// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostfs

import "os"

// OwnedByCurrentUser observes UID, not just permission bits. Privileged entry
// points must independently require UID0; this helper also supports tests run
// as an ordinary user. Group-write protection is checked by each file policy.
func OwnedByCurrentUser(file *os.File) bool {
	uid, _, err := Owner(file)
	return err == nil && uid == uint32(os.Geteuid())
}
func RootOwnedByCurrentUser(root *os.Root) bool {
	if root == nil {
		return false
	}
	file, err := root.Open(".")
	if err != nil {
		return false
	}
	owned := OwnedByCurrentUser(file)
	return file.Close() == nil && owned
}
