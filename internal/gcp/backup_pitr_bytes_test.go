// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/base64"
	"hash/crc32"
	"math/rand/v2"
	"testing"

	"github.com/klauspost/compress/s2"
)

func pitrTestCRC(p []byte) string {
	h := crc32.New(crc32.MakeTable(crc32.Castagnoli))
	_, _ = h.Write(p)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// pbmTestChunk returns the s2 stream PBM stores for decoded oplog bytes; PBM
// records len(decoded) as the chunk size.
func pbmTestChunk(decoded []byte) []byte {
	var out bytes.Buffer
	w := s2.NewWriter(&out)
	if _, err := w.Write(decoded); err != nil {
		panic(err)
	}
	if err := w.Close(); err != nil {
		panic(err)
	}
	return out.Bytes()
}

// growthFixtureChunk is the recovery fixtures' PITR chunk object: PBM records
// growthFixtureChunkDecoded bytes for a much smaller s2 stream.
const growthFixtureChunkDecoded = 6000

var growthFixtureChunk = pbmTestChunk(bytes.Repeat([]byte("x"), growthFixtureChunkDecoded))

func TestPBMChunkDecoderBindsRecordedLength(t *testing.T) {
	decoded := bytes.Repeat([]byte("oplog-entry "), 4096)
	stored := pbmTestChunk(decoded)
	if int64(len(stored)) >= int64(len(decoded)) || int64(len(stored)) > pbmChunkStoredLimit(int64(len(decoded))) {
		t.Fatal("fixture is not a compressed chunk within the stored limit")
	}
	incompressible := make([]byte, 64<<10)
	random := rand.New(rand.NewPCG(1, 2))
	for i := range incompressible {
		incompressible[i] = byte(random.Uint32())
	}
	if raw := pbmTestChunk(incompressible); int64(len(raw)) > pbmChunkStoredLimit(int64(len(incompressible))) {
		t.Fatal("stored limit below s2 framing of incompressible data")
	}
	for _, fault := range []string{"valid", "short record", "long record", "truncated", "raw", "corrupt"} {
		t.Run(fault, func(t *testing.T) {
			input, expected := stored, int64(len(decoded))
			switch fault {
			case "short record":
				expected--
			case "long record":
				expected++
			case "truncated":
				input = stored[:len(stored)-3]
			case "raw":
				input = decoded
			case "corrupt":
				input = bytes.Clone(stored)
				input[len(input)-1] ^= 0xff
			}
			d := newPBMChunkDecoder(expected)
			_, writeErr := d.Write(input)
			n, err := d.finish()
			ok := writeErr == nil && err == nil && n == expected
			if ok != (fault == "valid") {
				t.Fatal("decode decision", n, writeErr, err)
			}
		})
	}
	if pbmChunkStoredLimit(0) != 0 || pbmChunkStoredLimit(1<<40+1) != 0 {
		t.Fatal("invalid decoded length accepted")
	}
}
