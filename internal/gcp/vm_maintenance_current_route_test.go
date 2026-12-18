// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func currentMaintenanceRouteFixture(t *testing.T) (growthStorageSnapshot, growthStorageTarget, []byte, hostoperation.PITRVerificationInput, hostoperation.PITRByteVerification, string, string, string, time.Time) {
	t.Helper()
	_, r, snapshot, metadata, now := growthAvailabilityFixture(t)
	return currentMaintenanceRouteFrom(t, r, snapshot, metadata, strings.Repeat("c", 64), now)
}

func currentMaintenanceRouteFrom(t *testing.T, r *diskGrowthRecovery, snapshot growthStorageSnapshot, metadata []byte, configSHA string, now time.Time) (growthStorageSnapshot, growthStorageTarget, []byte, hostoperation.PITRVerificationInput, hostoperation.PITRByteVerification, string, string, string, time.Time) {
	t.Helper()
	var m retentionPBMMetadata
	if json.Unmarshal(metadata, &m) != nil {
		t.Fatal("metadata fixture")
	}
	backup := hostmongo.BackupSnapshot{MetadataID: strings.Repeat("a", 24), Name: m.Name, OperationID: m.OPID,
		MetadataSHA256: strings.Repeat("b", 64), ConfigurationSHA256: configSHA,
		FirstWrite: hostmongo.Timestamp{Seconds: m.First.T, Increment: m.First.I},
		LastWrite:  hostmongo.Timestamp{Seconds: m.Last.T, Increment: m.Last.I},
		Size:       m.Size, StartedAt: time.Unix(m.Start, 0).UTC(), CompletedAt: time.Unix(m.Completed, 0).UTC(), ObservedAt: now.Add(-3 * time.Second)}
	chunkObject := snapshot.Objects[2]
	chunk, err := parseRetentionChunk(growthMetadataObject(chunkObject), strings.TrimSuffix(snapshot.Prefix, "/"), r.replica, now)
	if err != nil {
		t.Fatal(err)
	}
	end := hostmongo.Timestamp{Seconds: uint32(chunk.End.Unix()), Increment: chunk.EndIncrement}
	start := hostmongo.Timestamp{Seconds: uint32(chunk.Start.Unix()), Increment: chunk.StartIncrement}
	window := hostmongo.PITRWindow{Backup: backup, ReplicaSet: r.replica, Chunks: 1, Bytes: growthFixtureChunkDecoded, End: end,
		IndexSHA256: strings.Repeat("d", 64), ClusterTime: hostmongo.Timestamp{Seconds: uint32(now.Unix()), Increment: 1}, ObservedAt: now.Add(-2 * time.Second)}
	window.Backup.ObservedAt = window.ObservedAt
	bridge := hostmongo.PITRBridge{Backup: backup, Found: true, MetadataID: strings.Repeat("e", 24), MetadataSHA256: strings.Repeat("f", 64),
		File: strings.TrimPrefix(chunkObject.Name, snapshot.Prefix), Start: start, End: end, Size: growthFixtureChunkDecoded, ObservedAt: now.Add(-time.Second)}
	bridge.Backup.ObservedAt = bridge.ObservedAt
	oplog := snapshot.Objects[1]
	oplog.Name = snapshot.Prefix + m.Replsets[0].OplogName + "/one.s2"
	oplog.Size = "100"
	oplog.CRC32C = pitrTestCRC(bytes.Repeat([]byte("x"), 100))
	snapshot.Objects = append(snapshot.Objects, oplog)
	slices.SortFunc(snapshot.Objects, func(a, b RestoreObject) int { return strings.Compare(a.Name, b.Name) })
	if _, err := parseGrowthStorage(growthSourceJSON(t, snapshot), snapshot.growthStorageTarget, now); err != nil {
		t.Fatal("current inventory fixture", err)
	}
	input := hostoperation.PITRVerificationInput{Completed: backup, Bridge: bridge, Window: window}
	// PBM records decoded chunk lengths (bridge, window); the listed object is its s2 stream.
	stored, err := strconv.ParseInt(chunkObject.Size, 10, 64)
	if err != nil || stored <= 0 || stored >= bridge.Size {
		t.Fatal("chunk object fixture", chunkObject.Size)
	}
	receipt := hostoperation.PITRByteVerification{Schema: "PITRByteVerificationV1", InputSHA256: input.SHA256(), Bucket: snapshot.Bucket,
		BucketDescriptorSHA256: strings.Repeat("a", 64), BucketSettingsSHA256: strings.Repeat("b", 64), Object: snapshot.Prefix + bridge.File,
		Generation: chunkObject.Generation, Metageneration: "1", Size: stored, DecodedSize: bridge.Size, CRC32C: chunkObject.CRC32C,
		SHA256: strings.Repeat("c", 64), ObservedAt: now.Add(-500 * time.Millisecond), VerifiedAt: now.Add(-250 * time.Millisecond), ValidUntil: now.Add(time.Minute)}
	if !receipt.Matches(input, now) {
		t.Fatal("byte receipt fixture")
	}
	return snapshot, snapshot.growthStorageTarget, metadata, input, receipt, configSHA, r.replica, r.review.Source.Member, now
}

func TestCurrentMaintenanceRouteMatchesScheduledBackupAndPausedPITR(t *testing.T) {
	snapshot, target, metadata, input, receipt, config, replica, member, now := currentMaintenanceRouteFixture(t)
	route, err := selectCurrentMaintenanceRoute(snapshot, target, metadata, input, receipt, config, replica, member, now, now)
	if err != nil || route.Home.Bucket.Name != target.Bucket || route.Home.Base != input.Completed.LastWrite || route.End != input.Window.End ||
		route.Home.MetadataSHA256 != backupHash(metadata) || len(route.Home.Files) != 4 || route.InputSHA256 != input.SHA256() ||
		!storageSHA256Pattern.MatchString(route.ByteReceiptSHA256) {
		t.Fatal("current route was not bound to the exact backup and index", route, err)
	}
	for _, fault := range []string{"configuration", "metadata id", "metadata digest", "backup operation", "backup size", "backup completion", "window end", "window bytes", "window count", "bridge file", "bridge size", "metadata bytes", "metadata operation", "metadata size", "metadata same paths", "missing dump", "missing oplog", "empty dump", "empty oplog", "missing chunk", "changed chunk size", "changed chunk checksum", "changed chunk generation", "foreign bucket", "stale window", "canceled route", "byte receipt expired", "byte receipt foreign", "byte receipt before bridge"} {
		t.Run(fault, func(t *testing.T) {
			listing := snapshot
			listing.Objects = append([]RestoreObject(nil), snapshot.Objects...)
			inputCopy := input
			receiptCopy := receipt
			body := bytes.Clone(metadata)
			configuration, at := config, now
			switch fault {
			case "configuration":
				configuration = strings.Repeat("0", 64)
			case "metadata id":
				inputCopy.Completed.MetadataID = strings.Repeat("0", 24)
			case "metadata digest":
				inputCopy.Completed.MetadataSHA256 = ""
			case "backup operation":
				inputCopy.Completed.OperationID = strings.Repeat("0", 24)
			case "backup size":
				inputCopy.Completed.Size++
			case "backup completion":
				// The host's completion may follow the metadata object's, never precede it.
				earlier := inputCopy.Completed.CompletedAt.Add(-time.Second)
				inputCopy.Completed.CompletedAt, inputCopy.Window.Backup.CompletedAt, inputCopy.Bridge.Backup.CompletedAt = earlier, earlier, earlier
				receiptCopy.InputSHA256 = inputCopy.SHA256()
			case "window end":
				inputCopy.Window.End.Increment++
			case "window bytes":
				inputCopy.Window.Bytes++
			case "window count":
				inputCopy.Window.Chunks++
			case "bridge file":
				inputCopy.Bridge.File = "foreign"
			case "bridge size":
				inputCopy.Bridge.Size++
			case "metadata bytes":
				body[0] ^= 1
			case "metadata operation", "metadata size", "metadata same paths":
				var m retentionPBMMetadata
				if json.Unmarshal(body, &m) != nil {
					t.Fatal("metadata")
				}
				switch fault {
				case "metadata operation":
					m.OPID = strings.Repeat("9", 24)
				case "metadata size":
					m.Size++
				case "metadata same paths":
					m.Replsets[0].OplogName = m.Replsets[0].BackupName
				}
				object := growthMetadataObject(listing.Objects[0])
				body, object = retentionMetadataBytes(t, m, object)
				listing.Objects[0].Size, listing.Objects[0].CRC32C = object.Size, object.CRC32C
			case "missing dump":
				listing.Objects = append(listing.Objects[:1], listing.Objects[2:]...)
			case "missing oplog":
				listing.Objects = append(listing.Objects[:2], listing.Objects[3:]...)
			case "empty dump":
				listing.Objects[1].Size = "0"
			case "empty oplog":
				listing.Objects[2].Size = "0"
			case "missing chunk":
				listing.Objects = listing.Objects[:len(listing.Objects)-1]
			case "changed chunk size":
				listing.Objects[len(listing.Objects)-1].Size = "501"
			case "changed chunk checksum":
				listing.Objects[len(listing.Objects)-1].CRC32C = "AQAAAA=="
			case "changed chunk generation":
				listing.Objects[len(listing.Objects)-1].Generation = "999"
			case "foreign bucket":
				listing.BucketState.Name = "foreign"
			case "stale window":
				at = now.Add(time.Minute)
			case "canceled route":
				inputCopy.Window.IndexSHA256 = ""
			case "byte receipt expired":
				receiptCopy.ValidUntil = now
			case "byte receipt foreign":
				receiptCopy.Bucket = "foreign"
			case "byte receipt before bridge":
				receiptCopy.ObservedAt = now.Add(-1500 * time.Millisecond)
			}
			if got, err := selectCurrentMaintenanceRoute(listing, target, body, inputCopy, receiptCopy, configuration, replica, member, at, at); err == nil || len(got.Home.Files) != 0 {
				t.Fatal("inconsistent backup/PITR route accepted", fault, got)
			}
		})
	}
}

// Live attempt 161: PBM wrote the metadata object (last_transition_ts 00:25:12)
// one second before pbmBackups recorded the backup done (00:25:13).
func TestCurrentMaintenanceRouteAcceptsMetadataWrittenBeforeHostCompletion(t *testing.T) {
	snapshot, target, metadata, input, receipt, config, replica, member, now := currentMaintenanceRouteFixture(t)
	later := input.Completed.CompletedAt.Add(time.Second)
	input.Completed.CompletedAt, input.Window.Backup.CompletedAt, input.Bridge.Backup.CompletedAt = later, later, later
	receipt.InputSHA256 = input.SHA256()
	if !later.Before(input.Completed.ObservedAt) || !receipt.Matches(input, now) {
		t.Fatal("fixture: the later host completion must still precede its observation")
	}
	route, err := selectCurrentMaintenanceRoute(snapshot, target, metadata, input, receipt, config, replica, member, now, now)
	if err != nil || route.Home.Base != input.Completed.LastWrite || len(route.Home.Files) != 4 {
		t.Fatal("metadata object written before the host's completion was refused", route, err)
	}
}

func TestCurrentMaintenanceRouteRefusesPITRGapAndOverrun(t *testing.T) {
	snapshot, target, metadata, input, receipt, config, replica, member, now := currentMaintenanceRouteFixture(t)
	at := now.Add(2 * time.Minute)
	firstEnd := time.Unix(int64(input.Window.End.Seconds), 0).UTC()
	secondEnd := firstEnd.Add(30 * time.Second)
	name := func(start, end time.Time) string {
		return fmt.Sprintf("%spbmPitr/%s/%s/%s-0.%s-0.oplog.s2", target.Prefix, replica, start.Format("20060102"),
			start.Format("20060102150405"), end.Format("20060102150405"))
	}
	second := snapshot.Objects[len(snapshot.Objects)-1]
	second.Name, second.Size, second.Generation, second.TimeCreated = name(firstEnd, secondEnd), "200", "900", now
	snapshot.Objects = append(snapshot.Objects, second)
	slices.SortFunc(snapshot.Objects, func(a, b RestoreObject) int { return strings.Compare(a.Name, b.Name) })
	input.Window.End = hostmongo.Timestamp{Seconds: uint32(secondEnd.Unix())}
	// Window bytes are PBM's decoded lengths; listed sizes are s2 streams.
	input.Window.Chunks, input.Window.Bytes = 2, growthFixtureChunkDecoded+2400
	input.Window.ClusterTime = hostmongo.Timestamp{Seconds: uint32(at.Unix())}
	input.Window.ObservedAt = at.Add(-2 * time.Second)
	input.Window.Backup.ObservedAt = input.Window.ObservedAt
	input.Bridge.ObservedAt = at.Add(-time.Second)
	input.Bridge.Backup.ObservedAt = input.Bridge.ObservedAt
	receipt.InputSHA256 = input.SHA256()
	receipt.ObservedAt, receipt.VerifiedAt, receipt.ValidUntil = at.Add(-500*time.Millisecond), at.Add(-250*time.Millisecond), at.Add(time.Minute)
	if route, err := selectCurrentMaintenanceRoute(snapshot, target, metadata, input, receipt, config, replica, member, at, at); err != nil || len(route.Home.Files) != 5 || route.End != input.Window.End {
		t.Fatal("continuous two-chunk route refused", err)
	}
	// A confirming re-read 40 s later judges the host's 30-second window
	// evidence when the route was established, and refuses it judged at its own
	// start or at a time after it (owner decision 2026-12-05).
	later := at.Add(40 * time.Second)
	if _, err := selectCurrentMaintenanceRoute(snapshot, target, metadata, input, receipt, config, replica, member, later, at); err != nil {
		t.Fatal("confirming re-read refused within the established window", err)
	}
	for _, evidenceAt := range []time.Time{later, later.Add(time.Second)} {
		if _, err := selectCurrentMaintenanceRoute(snapshot, target, metadata, input, receipt, config, replica, member, later, evidenceAt); err == nil {
			t.Fatal("stale window evidence admitted at", evidenceAt)
		}
	}
	for _, fault := range []string{"gap", "overrun", "wrong count"} {
		t.Run(fault, func(t *testing.T) {
			copy := snapshot
			copy.Objects = append([]RestoreObject(nil), snapshot.Objects...)
			candidate := input
			proof := receipt
			switch fault {
			case "gap":
				copy.Objects[len(copy.Objects)-1].Name = name(firstEnd.Add(time.Second), secondEnd)
			case "overrun":
				copy.Objects[len(copy.Objects)-1].Name = name(firstEnd, secondEnd.Add(time.Second))
			case "wrong count":
				candidate.Window.Chunks = 1
				proof.InputSHA256 = candidate.SHA256()
			}
			if route, err := selectCurrentMaintenanceRoute(copy, target, metadata, candidate, proof, config, replica, member, at, at); err == nil || len(route.Home.Files) != 0 {
				t.Fatal("incomplete paused PITR route accepted", fault, route)
			}
		})
	}
}
