// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Use synthetic bytes at the pinned catalog's actual sizes. Tiny correctness
// fixtures cannot reveal the cost of repeatedly hashing a complete runtime.
// This measures file validation only, not native process, metadata or DBus work.
// Files written within hashSettle of inspection are hashed on every pass;
// older ones reuse their first hash (see stampAfterHash).
func BenchmarkRuntimeRevalidateCatalogSized(b *testing.B) {
	var catalog catalog
	if err := json.Unmarshal(catalogJSON, &catalog); err != nil {
		b.Fatal(err)
	}
	directory := b.TempDir()
	var total int64
	for index := range catalog.Executables {
		executable := &catalog.Executables[index]
		name := filepath.Join(directory, strings.TrimPrefix(executable.Path, "/"))
		if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
			b.Fatal(err)
		}
		file, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0755)
		if err != nil {
			b.Fatal(err)
		}
		digest := sha256.New()
		chunk := make([]byte, 64<<10)
		for offset := range chunk {
			chunk[offset] = byte(offset + index)
		}
		writer := io.MultiWriter(file, digest)
		for left := executable.Size; left > 0; {
			count := min(left, int64(len(chunk)))
			if _, err := writer.Write(chunk[:count]); err != nil {
				_ = file.Close()
				b.Fatal(err)
			}
			left -= count
		}
		if err := file.Close(); err != nil {
			b.Fatal(err)
		}
		executable.SHA256 = hex.EncodeToString(digest.Sum(nil))
		total += executable.Size
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = root.Close() })
	installed, err := inspect(context.Background(), root, catalog.Executables, strings.Repeat("a", 64), uint32(os.Geteuid()), uint32(os.Getegid()))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(installed.Close)
	b.SetBytes(total)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if err := installed.Revalidate(context.Background()); err != nil {
			b.Fatal(err)
		}
	}
}
