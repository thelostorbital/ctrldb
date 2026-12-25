// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostmongo

import (
	"bytes"
	"encoding/hex"
	"testing"

	"go.mongodb.org/mongo-driver/v2/x/mongo/driver"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/wiremessage"
)

// Exercise the actual Mongo driver decompression boundary for GO-2026-6865.
// Synthetic frame data: https://github.com/klauspost/compress/security/advisories/GHSA-fpmh-frq8-7rj8
func TestMongoDriverRejectsUnsafeZstdTable(t *testing.T) {
	var frame []byte
	for _, part := range []struct {
		hex    string
		copies int
	}{
		{"28b52ffd003874060042b8320d1a00000090affaff030080ff7f", 1},
		{"a594524a29", 37},
		{"a5941200ad5603eeffdfb31a1c1a00e0ff1f0fb19c5acf4de41d7bab995e0151a473d8b1f3394b67f6ab1aab1aab1a", 1},
		{"8c31c61863", 1365}, {"8c31", 1},
		{"638c31c618", 1365}, {"632c", 1},
		{"31c618638c", 1365}, {"3146", 1},
		{"31c618638c", 1365}, {"310600", 1},
	} {
		data, err := hex.DecodeString(part.hex)
		if err != nil {
			t.Fatal(err)
		}
		frame = append(frame, bytes.Repeat(data, part.copies)...)
	}
	defer func() {
		if recover() != nil {
			t.Fatal("Mongo driver panicked while decoding an untrusted zstd frame")
		}
	}()
	opts := driver.CompressionOpts{Compressor: wiremessage.CompressorZstd, UncompressedSize: 100 * 1024, ZstdLevel: 1}
	if _, err := driver.DecompressPayload(frame, opts); err == nil {
		t.Fatal("unsafe Huffman weight table accepted")
	}
	// An error must not poison the driver's pooled decoder for the next message.
	plain := bytes.Repeat([]byte("synthetic Mongo response"), 32)
	encoded, err := driver.CompressPayload(plain, opts)
	if err != nil {
		t.Fatal(err)
	}
	opts.UncompressedSize = int32(len(plain))
	decoded, err := driver.DecompressPayload(encoded, opts)
	if err != nil || !bytes.Equal(decoded, plain) {
		t.Fatal("valid message failed after rejected frame", err)
	}
}
