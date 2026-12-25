// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"io"
	"os"

	"github.com/thelostorbital/ctrldb/internal/hostfs"
)

func readPrivateInput(root *os.Root, name string, limit int64) ([]byte, error) {
	fail := errors.New("private runner input rejected")
	before, err := root.Lstat(name)
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm() != 0600 || before.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || before.Size() <= 0 || before.Size() > limit {
		return nil, fail
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, fail
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) || !hostfs.OwnedByCurrentUser(file) {
		return nil, fail
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) != before.Size() {
		return nil, fail
	}
	after, err := root.Lstat(name)
	if err != nil || !os.SameFile(before, after) || after.Mode() != before.Mode() || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		return nil, fail
	}
	return data, nil
}
