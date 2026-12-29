// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/control"
)

var errOperationInspection = errors.New("operation inspection refused: private, bounded, stable local records are required")
var operationRecordName = regexp.MustCompile(`^(deployment|restore)-[a-z0-9.-]{1,240}\.json$`)

const operationSnapshotFileLimit = 16 << 20
const operationSnapshotTotalLimit = 256 << 20

type operationSnapshotFile struct {
	name string
	data []byte
	info os.FileInfo
}

// The snapshot retains evidence only. It never repairs files, imports live
// ownership or exposes a provider. All file content stays private to inspection.
type operationSnapshot struct {
	directory control.StateDirectory
	root      *os.Root
	identity  os.FileInfo
	names     []string
	files     []operationSnapshotFile
	ignored   int
}

func operationSnapshotNames(root *os.Root) ([]string, error) {
	f, err := root.Open(".")
	if err != nil {
		return nil, errOperationInspection
	}
	defer func() { _ = f.Close() }()
	entries, err := f.ReadDir(4097)
	if (err != nil && !errors.Is(err, io.EOF)) || len(entries) > 4096 {
		return nil, errOperationInspection
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	slices.Sort(names)
	return names, nil
}

func readOperationSnapshotFile(root *os.Root, name string) (operationSnapshotFile, error) {
	fail := func() (operationSnapshotFile, error) { return operationSnapshotFile{}, errOperationInspection }
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() < 0 || info.Size() > operationSnapshotFileLimit {
		return fail()
	}
	f, err := root.Open(name)
	if err != nil {
		return fail()
	}
	defer func() { _ = f.Close() }()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return fail()
	}
	raw, err := io.ReadAll(io.LimitReader(f, operationSnapshotFileLimit+1))
	after, statErr := f.Stat()
	if err != nil || statErr != nil || int64(len(raw)) != info.Size() || after.Size() != info.Size() || !after.ModTime().Equal(info.ModTime()) || after.Mode() != info.Mode() || f.Close() != nil {
		clear(raw)
		return fail()
	}
	return operationSnapshotFile{name, raw, after}, nil
}

func openOperationSnapshot(ctx context.Context, directory control.StateDirectory) (*operationSnapshot, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, errOperationInspection
	}
	if _, err := control.NewStateDirectory(directory.Path()); err != nil {
		return nil, errOperationInspection
	}
	info, err := os.Lstat(directory.Path())
	if err != nil {
		return nil, errOperationInspection
	}
	root, err := os.OpenRoot(directory.Path())
	if err != nil {
		return nil, errOperationInspection
	}
	s := &operationSnapshot{directory: directory, root: root, identity: info}
	ok := false
	defer func() {
		if !ok {
			s.close()
		}
	}()
	s.names, err = operationSnapshotNames(root)
	if err != nil {
		return nil, err
	}
	var total int64
	for _, name := range s.names {
		if ctx.Err() != nil {
			return nil, errOperationInspection
		}
		if !operationRecordName.MatchString(name) {
			// A temporary publish file might be the only remaining evidence of
			// an interrupted write. Never silently omit it from the warning count.
			s.ignored++
			continue
		}
		file, err := readOperationSnapshotFile(root, name)
		if err != nil {
			return nil, err
		}
		total += int64(len(file.data))
		if total > operationSnapshotTotalLimit {
			clear(file.data)
			return nil, errOperationInspection
		}
		s.files = append(s.files, file)
	}
	if !s.unchanged(ctx) {
		return nil, errOperationInspection
	}
	ok = true
	return s, nil
}

func (s *operationSnapshot) unchanged(ctx context.Context) bool {
	if s == nil || ctx == nil || ctx.Err() != nil {
		return false
	}
	if _, err := control.NewStateDirectory(s.directory.Path()); err != nil {
		return false
	}
	info, err := os.Lstat(s.directory.Path())
	if err != nil || !os.SameFile(info, s.identity) {
		return false
	}
	names, err := operationSnapshotNames(s.root)
	if err != nil || !slices.Equal(names, s.names) {
		return false
	}
	for _, original := range s.files {
		if ctx.Err() != nil {
			return false
		}
		current, err := readOperationSnapshotFile(s.root, original.name)
		if err != nil {
			return false
		}
		same := os.SameFile(original.info, current.info) && bytes.Equal(original.data, current.data)
		clear(current.data)
		if !same {
			return false
		}
	}
	return true
}

func (s *operationSnapshot) close() {
	if s == nil {
		return
	}
	for _, f := range s.files {
		clear(f.data)
	}
	if s.root != nil {
		_ = s.root.Close()
	}
}

func operationNameMatches(name, operation string) bool {
	_, suffix, found := strings.Cut(name, "-"+operation)
	return found && (strings.HasPrefix(suffix, ".") || strings.HasPrefix(suffix, "-"))
}
