// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/retention"
)

var errVMMaintenanceCurrentRoute = errors.New("VM maintenance current backup objects do not match the paused PBM backup and PITR index")

type maintenanceCurrentRoute struct {
	Home              growthRecoveryRoute
	End               hostmongo.Timestamp
	InputSHA256       string
	ByteReceiptSHA256 string
}

// selectCurrentMaintenanceRoute compares a host-authenticated completed backup
// and paused PITR index with one provider inventory. It does not download data
// objects, establish DR availability, rehearse a restore, or authorize a stop.
// Its caller must bracket the inventory and recheck live host/owner state.
// evidenceAt is when the host's PITR window and bridge evidence is judged
// (its 30-second freshness): the route check's own start, or for a
// confirming re-read, the start of the check that established the route
// (owner decision 2026-12-05). Everything else is judged at now.
func selectCurrentMaintenanceRoute(snapshot growthStorageSnapshot, target growthStorageTarget, metadata []byte, input hostoperation.PITRVerificationInput, receipt hostoperation.PITRByteVerification, configurationSHA, replica, member string, now, evidenceAt time.Time) (maintenanceCurrentRoute, error) {
	// Refusals are numbered in source order ("route selection step N").
	fail := func(step int) (maintenanceCurrentRoute, error) {
		return maintenanceCurrentRoute{}, refusalError{errVMMaintenanceCurrentRoute, fmt.Sprintf("route selection step %d", step)}
	}
	backup, window, bridge := input.Completed, input.Window, input.Bridge
	metadataID, idErr := hex.DecodeString(backup.MetadataID)
	if !target.valid() || !iamValidUTC(now) || !iamValidUTC(evidenceAt) || evidenceAt.After(now) || !storageSHA256Pattern.MatchString(configurationSHA) || backup.ConfigurationSHA256 != configurationSHA ||
		idErr != nil || len(metadataID) != 12 || backup.MetadataID != strings.ToLower(backup.MetadataID) || backup.MetadataID == strings.Repeat("0", 24) ||
		!storageSHA256Pattern.MatchString(backup.MetadataSHA256) || !window.MatchesBackup(backup, replica, evidenceAt) || window.Chunks == 0 ||
		!bridge.MatchesBackup(backup, replica, evidenceAt) || bridge.ObservedAt.Before(window.ObservedAt) ||
		(retentionPBMTime{window.End.Seconds, window.End.Increment}).before(retentionPBMTime{bridge.End.Seconds, bridge.End.Increment}) ||
		!receipt.Matches(input, now) || receipt.ObservedAt.Before(bridge.ObservedAt) || receipt.Bucket != target.Bucket || receipt.Object != target.Prefix+bridge.File ||
		backup.Name != "ctrldb-"+backup.OperationID || backup.Size <= 0 || backup.StartedAt.Location() != time.UTC ||
		backup.CompletedAt.Location() != time.UTC || backup.ObservedAt.Location() != time.UTC || backup.StartedAt.After(backup.CompletedAt) ||
		backup.CompletedAt.After(backup.ObservedAt) || !strings.HasSuffix(member, ":27017") {
		return fail(1)
	}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return fail(2)
	}
	live, err := parseGrowthStorage(raw, target, now)
	if err != nil {
		return fail(3)
	}
	prefix := strings.TrimSuffix(target.Prefix, "/")
	metadataName := prefix + "/" + backup.Name + ".pbm.json"
	var metadataObject RestoreObject
	for _, object := range live.Objects {
		if object.Name == metadataName {
			metadataObject = object
			break
		}
	}
	if metadataObject.Name == "" || len(metadata) == 0 || len(metadata) > 1<<20 {
		return fail(4)
	}
	parsed, err := parseRetentionMetadata(metadata, growthMetadataObject(metadataObject), target.Bucket, prefix, replica, member, now)
	// PBM writes the metadata object before it records the backup done in
	// pbmBackups, so the object's completion second may precede the host's
	// (live attempt 161: object 00:25:12, pbmBackups 00:25:13). It must lie
	// within the host-observed backup; identity and coverage stay exact.
	if err != nil || parsed.Name != backup.Name || parsed.CompletedAt.Before(backup.StartedAt) || parsed.CompletedAt.After(backup.CompletedAt) ||
		parsed.RestoreTime.Unix() != int64(backup.LastWrite.Seconds) || parsed.RestoreIncrement != backup.LastWrite.Increment {
		return fail(5)
	}
	var m retentionPBMMetadata
	if decodeVersionJSON(metadata, &m) != nil || m.OPID != backup.OperationID || m.Size != backup.Size ||
		m.Start != backup.StartedAt.Unix() ||
		m.First != (retentionPBMTime{backup.FirstWrite.Seconds, backup.FirstWrite.Increment}) ||
		m.Last != (retentionPBMTime{backup.LastWrite.Seconds, backup.LastWrite.Increment}) {
		return fail(6)
	}
	root := prefix + "/" + backup.Name + "/" + replica + "/"
	for _, name := range []string{m.Replsets[0].BackupName, m.Replsets[0].OplogName} {
		if !strings.HasPrefix(name, backup.Name+"/"+replica+"/") || path.Clean(name) != name || strings.Contains(name, "../") {
			return fail(7)
		}
	}
	dumpName := prefix + "/" + m.Replsets[0].BackupName
	oplogName := prefix + "/" + m.Replsets[0].OplogName
	if dumpName == oplogName || strings.HasPrefix(dumpName, oplogName+"/") || strings.HasPrefix(oplogName, dumpName+"/") {
		return fail(8)
	}
	route := growthRecoveryRoute{Bucket: live.BucketState, MetadataSHA256: backupHash(metadata), Base: backup.LastWrite, Point: window.End.Seconds,
		Files: []RestoreObject{metadataObject}}
	var dump, oplog bool
	type candidateChunk struct {
		object RestoreObject
		chunk  retention.Chunk
	}
	var chunks []candidateChunk
	for _, object := range live.Objects {
		switch {
		case strings.HasPrefix(object.Name, prefix+"/"+backup.Name+"/"):
			if !strings.HasPrefix(object.Name, root) {
				return fail(9)
			}
			size, err := strconv.ParseInt(object.Size, 10, 64)
			if err != nil || size <= 0 {
				return fail(10)
			}
			route.Files = append(route.Files, object)
			dump = dump || object.Name == dumpName
			oplog = oplog || object.Name == oplogName || strings.HasPrefix(object.Name, oplogName+"/")
		case strings.HasPrefix(object.Name, prefix+"/pbmPitr/"+replica+"/"):
			chunk, err := parseRetentionChunk(growthMetadataObject(object), prefix, replica, now)
			if err != nil {
				return fail(11)
			}
			end := retentionPBMTime{uint32(chunk.End.Unix()), chunk.EndIncrement}
			start := retentionPBMTime{uint32(chunk.Start.Unix()), chunk.StartIncrement}
			if (retentionPBMTime{backup.LastWrite.Seconds, backup.LastWrite.Increment}).before(end) &&
				!((retentionPBMTime{window.End.Seconds, window.End.Increment}).before(start)) {
				chunks = append(chunks, candidateChunk{object, chunk})
			}
		}
	}
	if !dump || !oplog || len(chunks) != window.Chunks {
		return fail(12)
	}
	slices.SortFunc(chunks, func(a, b candidateChunk) int {
		ca, cb := a.chunk, b.chunk
		if n := ca.Start.Compare(cb.Start); n != 0 {
			return n
		}
		if ca.StartIncrement < cb.StartIncrement {
			return -1
		}
		if ca.StartIncrement > cb.StartIncrement {
			return 1
		}
		return strings.Compare(a.object.Name, b.object.Name)
	})
	cursor := retentionPBMTime{backup.LastWrite.Seconds, backup.LastWrite.Increment}
	end := retentionPBMTime{window.End.Seconds, window.End.Increment}
	// window.Bytes and bridge.Size are PBM's decoded chunk lengths; the listed
	// objects are s2 streams. The bridge chunk is matched to the byte receipt's
	// stored size, and coverage is checked by timestamps, never by summed sizes.
	var bridgeMatches int64
	for _, candidate := range chunks {
		object, chunk := candidate.object, candidate.chunk
		size, sizeErr := strconv.ParseInt(object.Size, 10, 64)
		if sizeErr != nil || size <= 0 {
			return fail(13)
		}
		start := retentionPBMTime{uint32(chunk.Start.Unix()), chunk.StartIncrement}
		chunkEnd := retentionPBMTime{uint32(chunk.End.Unix()), chunk.EndIncrement}
		if cursor.before(start) || end.before(chunkEnd) {
			return fail(14)
		}
		if cursor.before(chunkEnd) {
			cursor = chunkEnd
		}
		if object.Name == prefix+"/"+bridge.File && size == receipt.Size && object.Generation == receipt.Generation &&
			object.CRC32C == receipt.CRC32C &&
			chunk.Start.Unix() == int64(bridge.Start.Seconds) && chunk.StartIncrement == bridge.Start.Increment &&
			chunk.End.Unix() == int64(bridge.End.Seconds) && chunk.EndIncrement == bridge.End.Increment {
			bridgeMatches++
		}
		route.Files = append(route.Files, object)
	}
	if cursor != end || bridgeMatches != 1 {
		return fail(15)
	}
	slices.SortFunc(route.Files, func(a, b RestoreObject) int { return strings.Compare(a.Name, b.Name) })
	receiptRaw, err := json.Marshal(receipt)
	if err != nil {
		return fail(16)
	}
	return maintenanceCurrentRoute{route, window.End, input.SHA256(), backupHash(receiptRaw)}, nil
}
