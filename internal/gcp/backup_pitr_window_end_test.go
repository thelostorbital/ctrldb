// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// Reuse the real SDK-boundary fixture and fault injection from the bridge
// regression suite, but verify a later chunk and bind the complete window.
func testPITRWindowEndVerification(t *testing.T, c *ReadClient, sdk string, r BackupDenyRequest, bucket control.BucketDescriptor, original hostmongo.BackupSnapshot, tail hostmongo.PITRBridge, replica, name string, cap int64, fault string, now time.Time) {
	t.Helper()
	input := hostmongo.PITRWindowEnd{Window: hostmongo.PITRWindow{Backup: tail.Backup, ReplicaSet: replica, Chunks: 2, Bytes: 256, End: tail.End, IndexSHA256: strings.Repeat("b", 64), ClusterTime: tail.End, ObservedAt: now}, Chunk: hostmongo.PITRWindowChunk{MetadataID: tail.MetadataID, MetadataSHA256: tail.MetadataSHA256, File: tail.File, Start: tail.Start, End: tail.End, Size: tail.Size}}
	if input.Chunk.Start.Seconds <= original.LastWrite.Seconds {
		t.Fatal("fixture did not select a later chunk")
	}
	if fault == "bytes window foreign" {
		input.Chunk.File = "../foreign"
	}
	if fault == "bytes window stale" {
		c.clock = func() time.Time { return now.Add(31 * time.Second) }
	}
	if fault == "bytes window long" || fault == "bytes window expired" || fault == "bytes window rollback" {
		c.clock = func() time.Time {
			log, _ := os.ReadFile(filepath.Join(sdk, "commands.log"))
			if strings.Contains(string(log), "storage cat ") {
				switch fault {
				case "bytes window expired":
					return now.Add(time.Minute)
				case "bytes window rollback":
					return now.Add(5 * time.Second)
				default:
					return now.Add(40 * time.Second)
				}
			}
			if strings.Contains(string(log), "storage objects describe ") {
				return now.Add(15 * time.Second)
			}
			return now
		}
	}
	proof, err := c.VerifyBackupPITRWindowEndBytes(context.Background(), "operator@example.invalid", r, bucket, original, input, cap)
	success := fault == "bytes window" || fault == "bytes window long"
	if (err == nil) != success {
		t.Fatal("window byte verification decision", err)
	}
	commands, _ := os.ReadFile(filepath.Join(sdk, "commands.log"))
	log := string(commands)
	if !success && proof != (hostoperation.PITRWindowEndByteVerification{}) {
		t.Fatal("failure returned evidence")
	}
	if success {
		if !proof.Matches(input, original, c.clock().UTC()) || proof.Object != name || proof.Generation != "1234567890123456" || proof.Size != cap || proof.DecodedSize != tail.Size {
			t.Fatal("lost selected chunk binding")
		}
		if strings.Count(log, "storage cat ") != 1 || strings.Count(log, "storage objects describe ") != 4 || !strings.Contains(log, "#1234567890123456") {
			t.Fatal("missing generation-pinned download and metadata brackets")
		}
		bad := proof
		bad.Object += "foreign"
		if bad.Matches(input, original, c.clock().UTC()) {
			t.Fatal("foreign object accepted")
		}
		changed := input
		changed.Chunk.MetadataID = strings.Repeat("2", 24)
		if proof.Matches(changed, original, c.clock().UTC()) {
			t.Fatal("different index accepted")
		}
		if proof.Matches(input, original, proof.ValidUntil) {
			t.Fatal("expired receipt accepted")
		}
	}
	if fault == "bytes window stale" || fault == "bytes window foreign" {
		if log != "" {
			t.Fatal("invalid input invoked provider")
		}
	}
	if fault == "bytes window budget" && strings.Contains(log, "storage cat ") {
		t.Fatal("over-budget object downloaded")
	}
	if fault == "bytes window expired" || fault == "bytes window rollback" {
		if strings.Count(log, "storage objects describe ") != 2 {
			t.Fatal("read continued after expiry or rollback")
		}
	}
	for _, verb := range []string{" create ", " update ", " delete ", " cp "} {
		if strings.Contains(log, verb) {
			t.Fatal("verification mutated provider")
		}
	}
}
