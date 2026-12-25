// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostinstall

import (
	"archive/tar"
	"context"
	"errors"
	"io"
)

// ReadArchive reads an uncompressed, bounded USTAR release without extracting
// any file. It accepts only sorted regular files with canonical ownership and
// modes. Cancellation is checked between reads; callers must also interrupt a
// blocking source (for example close stdin) when its context is canceled.
func ReadArchive(ctx context.Context, trustedKey []byte, source io.Reader) (Bundle, error) {
	if ctx == nil || source == nil || ctx.Err() != nil {
		return Bundle{}, errors.New("invalid host archive request")
	}
	counter := &contextReader{ctx: ctx, source: source}
	bounded := io.LimitReader(counter, maxBundleBytes+(1<<20)+1)
	archive := tar.NewReader(bounded)
	payload := make(map[string][]byte)
	var manifest, signature []byte
	previous := ""
	total := int64(0)
	count := 0
	var padding int64
	for {
		before := counter.count
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			if counter.count-before != padding+1024 {
				return Bundle{}, errors.New("incomplete host archive terminator")
			}
			break
		}
		if err != nil {
			return Bundle{}, errors.New("invalid host archive")
		}
		count++
		if count > 66 || header.Format != tar.FormatUSTAR || header.Typeflag != tar.TypeReg || header.Name <= previous || header.Size < 1 || header.Uid != 0 || header.Gid != 0 || header.Uname != "" || header.Gname != "" || header.Linkname != "" {
			return Bundle{}, errors.New("invalid host archive entry")
		}
		previous = header.Name
		padding = (512 - header.Size%512) % 512
		limit := int64(maxBundleBytes)
		switch header.Name {
		case "release-manifest.json":
			limit = 65536
			if header.Mode != 0640 {
				return Bundle{}, errors.New("invalid host manifest mode")
			}
		case "release-manifest.sig":
			limit = 256
			if header.Mode != 0640 {
				return Bundle{}, errors.New("invalid host signature mode")
			}
		default:
			if header.Mode != 0640 && header.Mode != 0750 || !permittedFile(File{Name: header.Name, Mode: uint32(header.Mode)}) {
				return Bundle{}, errors.New("unexpected host archive path")
			}
		}
		if header.Size > limit || total+header.Size > maxBundleBytes+65536+256 {
			return Bundle{}, errors.New("host archive exceeds size limit")
		}
		data, err := io.ReadAll(io.LimitReader(archive, header.Size+1))
		if err != nil || int64(len(data)) != header.Size {
			return Bundle{}, errors.New("host archive payload read failed")
		}
		total += header.Size
		switch header.Name {
		case "release-manifest.json":
			manifest = data
		case "release-manifest.sig":
			signature = data
		default:
			payload[header.Name] = data
		}
	}
	// Do not silently accept appended archives, garbage, or unbounded padding.
	trailing, err := io.ReadAll(io.LimitReader(bounded, 1))
	if err != nil || len(trailing) != 0 || ctx.Err() != nil {
		return Bundle{}, errors.New("host archive trailing data or interruption")
	}
	return Verify(trustedKey, manifest, signature, payload)
}

type contextReader struct {
	ctx    context.Context
	source io.Reader
	count  int64
}

func (r *contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := r.source.Read(p)
	r.count += int64(n)
	return n, err
}
