// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"io"
	"os"
	"strings"
)

// Inspect verifies installed payloads using an independently supplied trusted
// key. The installed key file is compared, never adopted as a trust source.
// A runner must still hold the host lock and pin executable identity between
// this observation and dispatch; this observation alone authorizes no execution.
func Inspect(ctx context.Context, root *os.Root, trustedKey []byte) (Bundle, error) {
	if ctx == nil || root == nil || ctx.Err() != nil || !hostfs.RootOwnedByCurrentUser(root) {
		return Bundle{}, errors.New("invalid host inspection request")
	}
	target, err := root.Readlink("bin")
	if err != nil || !strings.HasPrefix(target, ".release-") || !hashPattern.MatchString(strings.TrimPrefix(target, ".release-")) {
		return Bundle{}, errors.New("invalid host activation identity")
	}
	info, err := root.Lstat(target)
	if err != nil || !info.IsDir() || !exactPermissions(info.Mode(), 0700) {
		return Bundle{}, errors.New("unsafe host release directory")
	}
	release, err := root.OpenRoot(target)
	if err != nil {
		return Bundle{}, errors.New("host release directory unavailable")
	}
	defer func() { _ = release.Close() }()
	if !hostfs.RootOwnedByCurrentUser(release) {
		return Bundle{}, errors.New("unsafe host release owner")
	}
	manifest, err := readRegular(release, "release-manifest.json", 65536, 0640)
	if err != nil {
		return Bundle{}, err
	}
	signature, err := readRegular(release, "release-manifest.sig", 256, 0640)
	if err != nil {
		return Bundle{}, err
	}
	key, err := readRegular(release, "release-key.pem", 4096, 0640)
	if err != nil {
		return Bundle{}, err
	}
	if !bytes.Equal(key, trustedKey) {
		return Bundle{}, errors.New("host release key changed")
	}
	var document Manifest
	if err := json.Unmarshal(manifest, &document); err != nil || len(document.Files) < 3 || len(document.Files) > 64 {
		return Bundle{}, errors.New("invalid installed host manifest")
	}
	payload := make(map[string][]byte, len(document.Files))
	remaining := maxBundleBytes
	for _, file := range document.Files {
		if ctx.Err() != nil {
			return Bundle{}, errors.New("host inspection interrupted")
		}
		if !permittedFile(file) {
			return Bundle{}, errors.New("invalid installed host path")
		}
		data, err := readRegular(release, file.Name, remaining, os.FileMode(file.Mode))
		if err != nil {
			return Bundle{}, err
		}
		remaining -= len(data)
		payload[file.Name] = data
	}
	verified, err := Verify(trustedKey, manifest, signature, payload)
	if err != nil {
		return Bundle{}, err
	}
	after, err := root.Readlink("bin")
	if err != nil || target != after || target != ".release-"+verified.Digest() || ctx.Err() != nil {
		return Bundle{}, errors.New("host activation changed during verification")
	}
	return verified, nil
}
func readRegular(root *os.Root, name string, limit int, mode os.FileMode) ([]byte, error) {
	before, err := root.Lstat(name)
	if err != nil || !before.Mode().IsRegular() || !exactPermissions(before.Mode(), mode) || before.Size() < 1 || before.Size() > int64(limit) {
		return nil, errors.New("invalid installed host file")
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, errors.New("installed host file unavailable")
	}
	defer func() { _ = file.Close() }()
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) || !hostfs.OwnedByCurrentUser(file) {
		return nil, errors.New("installed host file identity changed")
	}
	// The checked size bounds this allocation. Read one extra byte so growth
	// still fails, without repeatedly growing and copying executable buffers.
	data := make([]byte, int(before.Size())+1)
	n, err := io.ReadFull(file, data)
	if err != io.ErrUnexpectedEOF || int64(n) != before.Size() || !hostfs.OwnedByCurrentUser(file) {
		return nil, errors.New("installed host file read failed")
	}
	return data[:n], nil
}

func exactPermissions(actual, expected os.FileMode) bool {
	return actual.Perm() == expected && actual&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) == 0
}
