// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostinstall

import (
	"archive/tar"
	"bytes"
	"context"
	"sort"
	"testing"
)

func fixtureArchive(t *testing.T, f signedFixture, change func(*tar.Header)) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	files := make(map[string][]byte)
	for name, data := range f.payload {
		files[name] = data
	}
	files["release-manifest.json"] = f.manifest
	files["release-manifest.sig"] = f.signature
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		mode := int64(0640)
		if name == "ctrldb-agent" || name == "ctrldb-run" {
			mode = 0750
		}
		header := &tar.Header{Name: name, Mode: mode, Size: int64(len(files[name])), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}
		if change != nil {
			change(header)
		}
		if err := writer.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if header.Typeflag == tar.TypeReg {
			if _, err := writer.Write(files[name]); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}
func TestReadArchiveVerifiesWithoutExtraction(t *testing.T) {
	f := fixture(t)
	archive := fixtureArchive(t, f, nil)
	bundle, err := ReadArchive(context.Background(), f.public, bytes.NewReader(archive))
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Digest() != f.verified(t).Digest() {
		t.Fatal("wrong archive identity")
	}
	for _, data := range [][]byte{archive[:len(archive)-512], archive[:len(archive)-1024], append(append([]byte(nil), archive...), 1), archive[:100]} {
		if _, err := ReadArchive(context.Background(), f.public, bytes.NewReader(data)); err == nil {
			t.Fatal("truncated or appended archive accepted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ReadArchive(ctx, f.public, bytes.NewReader(archive)); err == nil {
		t.Fatal("canceled archive accepted")
	}
}
func TestReadArchiveRejectsUnexpectedFilesystemEntries(t *testing.T) {
	for name, change := range map[string]func(*tar.Header){
		"escape":    func(h *tar.Header) { h.Name = "../" + h.Name },
		"owner":     func(h *tar.Header) { h.Uid = 1234 },
		"mode":      func(h *tar.Header) { h.Mode = 0777 },
		"duplicate": func(h *tar.Header) { h.Name = "ctrldb-agent"; h.Mode = 0750 },
		"symlink":   func(h *tar.Header) { h.Typeflag = tar.TypeSymlink; h.Linkname = "outside"; h.Size = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			f := fixture(t)
			data := fixtureArchive(t, f, change)
			if _, err := ReadArchive(context.Background(), f.public, bytes.NewReader(data)); err == nil {
				t.Fatal("unsafe archive accepted")
			}
		})
	}
}
