// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func pitrTestCRC(p []byte) string {
	h := crc32.New(crc32.MakeTable(crc32.Castagnoli))
	_, _ = h.Write(p)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}
func TestPITRByteProcessNeverReturnsPartialOrUnverifiedDigest(t *testing.T) {
	for _, fault := range []string{"valid", "corrupt", "short", "oversize", "exit", "diagnostics", "canceled", "traversal", "wildcard", "generation", "budget"} {
		t.Run(fault, func(t *testing.T) {
			scenario := "valid"
			if fault == "diagnostics" {
				scenario = "pitr-byte-diagnostics"
			}
			c, sdk := testReadClient(t, scenario, 30*time.Second)
			if e := os.Mkdir(filepath.Join(sdk, "responses"), 0700); e != nil {
				t.Fatal(e)
			}
			data := []byte("synthetic PITR bytes")
			target := backupObjectReadTarget{"operator@example.invalid", "example-project", "example-backups", "prefix/pbmPitr/rs0/chunk.s2", "123", int64(len(data)), pitrTestCRC(data)}
			payload := string(data)
			exit := 0
			switch fault {
			case "corrupt":
				payload = "Synthetic PITR bytes"
			case "short":
				payload = payload[:len(payload)-1]
			case "oversize":
				payload += "extra"
			case "exit":
				exit = 1
			case "traversal":
				target.object = "../escape"
			case "wildcard":
				target.object = "prefix/*"
			case "generation":
				target.generation = "0123"
			case "budget":
				target.size = 0
			}
			key := "storage_cat_gs:__example-backups_prefix_pbmPitr_rs0_chunk.s2#123"
			scriptResponse(t, sdk, key, payload, exit)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			got, e := c.boundary.hashBackupObject(ctx, target, 30*time.Second)
			if (e == nil) != (fault == "valid") {
				t.Fatal("digest decision", e)
			}
			if fault == "valid" {
				sum := sha256.Sum256(data)
				if got.Bytes != int64(len(data)) || got.CRC32C != target.crc32c || got.SHA256 != hex.EncodeToString(sum[:]) {
					t.Fatal("wrong digest")
				}
			} else if got != (backupObjectDigest{}) {
				t.Fatal("failure exposed partial digest")
			}
			log, _ := os.ReadFile(filepath.Join(sdk, "commands.log"))
			if fault == "canceled" || fault == "traversal" || fault == "wildcard" || fault == "generation" || fault == "budget" {
				if len(log) > 0 {
					t.Fatal("invalid target invoked process")
				}
			} else if strings.Count(string(log), "storage cat") != 1 || !strings.Contains(string(log), "#123 --account=operator@example.invalid --project=example-project") {
				t.Fatal("unpinned or repeated read")
			}
		})
	}
}
func TestPITRByteProcessCancellationAfterOutput(t *testing.T) {
	c, sdk := testReadClient(t, "pitr-byte-stall", 30*time.Second)
	target := backupObjectReadTarget{"operator@example.invalid", "example-project", "example-backups", "prefix/chunk.s2", "123", 10, pitrTestCRC([]byte("0123456789"))}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, e := c.boundary.hashBackupObject(ctx, target, 30*time.Second); done <- e }()
	until := time.Now().Add(20 * time.Second)
	for {
		if _, e := os.Stat(filepath.Join(sdk, "byte-stream-started")); e == nil {
			break
		}
		if time.Now().After(until) {
			cancel()
			<-done
			t.Fatal("helper never started")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("canceled stream succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("canceled process did not terminate")
	}
}
