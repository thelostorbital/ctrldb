// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"io"

	"github.com/klauspost/compress/s2"
)

// PBM 2.15 records an oplog chunk's size as the oplog bytes it read before s2
// stream compression (storage.UploadWithOpts returns the source WriteTo count),
// while Cloud Storage holds the compressed stream. Live attempt 132 recorded
// 257523 bytes for a 21783-byte object. A chunk object is therefore bound to
// its PBM record by decoding the downloaded generation and requiring the
// decoded length to equal the recorded size; its stored size is only bounded.

// pbmChunkStoredLimit bounds the stored s2 stream for a decoded length. The s2
// writer stores a block that does not compress as raw data behind an 8-byte
// chunk header, its blocks are at least 4 KiB, and the stream identifier is 10
// bytes; the slack covers rounding and the identifier.
func pbmChunkStoredLimit(decoded int64) int64 {
	if decoded <= 0 || decoded > 1<<40 {
		return 0
	}
	return decoded + decoded/512 + 64<<10
}

// pbmChunkDecoder counts the s2-decoded bytes of a streamed object without
// retaining them. It verifies the stream's block checksums and stops reading
// one byte past the expected length. finish must always be called.
type pbmChunkDecoder struct {
	pw   *io.PipeWriter
	done chan struct{}
	n    int64
	err  error
}

func newPBMChunkDecoder(expected int64) *pbmChunkDecoder {
	pr, pw := io.Pipe()
	d := &pbmChunkDecoder{pw: pw, done: make(chan struct{})}
	go func() {
		defer close(d.done)
		d.n, d.err = io.Copy(io.Discard, io.LimitReader(s2.NewReader(pr), expected+1))
		// Refuse further input once decoding has stopped for any reason.
		_ = pr.CloseWithError(errBackupDeny)
	}()
	return d
}

func (d *pbmChunkDecoder) Write(p []byte) (int, error) { return d.pw.Write(p) }

// finish ends the input stream and returns the decoded length.
func (d *pbmChunkDecoder) finish() (int64, error) {
	_ = d.pw.Close()
	<-d.done
	return d.n, d.err
}
