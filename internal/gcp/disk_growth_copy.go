// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

type growthRestoreCopyListing struct {
	Schema  string
	Objects []RestoreObject
	Bytes   int64
}

type growthRestoreCopyVerified struct {
	Schema string
	Copied []RestoreObject
}

type growthRestoreCreateIntent struct {
	Schema    string
	Insert    restoreInsert
	Ownership json.RawMessage
}

type growthRestoreCreateResult struct {
	Response       json.RawMessage
	Succeeded      bool
	Sent, Received time.Time
}

// readGrowthRestoreCopies traces the signed destination generations back to
// the original source listing and each successful, exact-generation copy.
// Call only after readGrowthRestoreStorage verifies the permit and host receipt.
// The result is historical identity evidence, never current availability.
func readGrowthRestoreCopies(s *diskGrowthSource, review provision.RestoreReview) ([]RestoreObject, error) {
	fail := func() ([]RestoreObject, error) { return nil, errDiskGrowthRecovery }
	op := review.OperationID
	prefix := "deployment-operation-" + op
	var listing growthRestoreCopyListing
	var verified growthRestoreCopyVerified
	var protection restoreCopyProtection
	var storage growthRestoreIntent
	var stepPermit hostoperation.PBMStorageStepProtectionPermit
	target, _, err := review.Target()
	if err != nil || !s.read(prefix+".restore-copy-listing.json", &listing) || !s.read(prefix+".restore-copy-verified.json", &verified) || !s.read("restore-host-session-"+op+".storage-record-protection.json", &protection) || !s.read("host-admission-"+op+".protection.storage.record.intent.json", &storage) || !canonicalGrowthRecord(storage.Document, &stepPermit) {
		return fail()
	}
	permit := stepPermit.Protection
	if listing.Schema != "RestoreCopyListingV1" || verified.Schema != "RestoreCopyVerifiedV1" || len(listing.Objects) == 0 || len(listing.Objects) > restoreMaxCopyObjects || len(listing.Objects) != len(verified.Copied) || !sameGrowthRecord(verified.Copied, protection.Copied) || listing.Bytes < 0 || listing.Bytes > review.MaxCopyBytes {
		return fail()
	}
	var bucket struct {
		ID               string      `json:"id"`
		Name             string      `json:"name"`
		ProjectNumber    json.Number `json:"projectNumber"`
		Generation       json.Number `json:"generation"`
		Metageneration   json.Number `json:"metageneration"`
		TimeCreated      time.Time   `json:"timeCreated"`
		Location         string      `json:"location"`
		SoftDeletePolicy struct {
			RetentionDurationSeconds json.Number `json:"retentionDurationSeconds"`
			EffectiveTime            time.Time   `json:"effectiveTime"`
		} `json:"softDeletePolicy"`
		Versioning struct {
			Enabled bool `json:"enabled"`
		} `json:"versioning"`
	}
	if decodeNetworkProviderJSON(protection.Bucket, &bucket) != nil || bucket.Name != target.Bucket || bucket.ProjectNumber.String() != review.ProjectNumber || !restoreGenerationPattern.MatchString(bucket.Generation.String()) || !restoreGenerationPattern.MatchString(bucket.Metageneration.String()) || !iamValidUTC(bucket.TimeCreated) || bucket.TimeCreated.Before(approvedAt(s.approval).Add(-5*time.Minute)) || bucket.TimeCreated.After(permit.ObservedAt) {
		return fail()
	}
	objectPrefix := strings.TrimSuffix(review.Source.Prefix, "/") + "/"
	var total int64
	metadata := false
	previous := approvedAt(s.approval)
	for i, original := range listing.Objects {
		copy := verified.Copied[i]
		size, err := strconv.ParseInt(original.Size, 10, 64)
		crc, crcErr := base64.StdEncoding.DecodeString(original.CRC32C)
		if err != nil || size < 0 || size > review.MaxCopyBytes-total || crcErr != nil || len(crc) != 4 || base64.StdEncoding.EncodeToString(crc) != original.CRC32C || !original.validIn(review.Source.Bucket, objectPrefix) || !copy.validIn(target.Bucket, objectPrefix) || containsDotSegment(original.Name) || (i > 0 && listing.Objects[i-1].Name >= original.Name) || copy.Name != original.Name || copy.Size != original.Size || copy.CRC32C != original.CRC32C || !iamValidUTC(original.TimeCreated) || !iamValidUTC(copy.TimeCreated) {
			return fail()
		}
		total += size
		if original.Name == review.Backup.MetadataObject {
			if original.Generation != review.Backup.MetadataGeneration || !original.TimeCreated.Equal(review.Backup.MetadataCreated) {
				return fail()
			}
			metadata = true
		}
		name := fmt.Sprintf("%s.restore-copy-%05d", prefix, i+1)
		var intent growthRestoreCreateIntent
		var result growthRestoreCreateResult
		if !s.read(name+"-intent.json", &intent) || !s.read(name+"-result.json", &result) {
			return fail()
		}
		want := restoreStorageTarget{Account: review.Account, Project: review.Project, Kind: "copy", Bucket: review.Source.Bucket, Prefix: objectPrefix, Name: original.Name, Generation: original.Generation, Destination: target.Bucket}
		var reply restoreStorageReply
		if intent.Schema != "RestoreCreateIntentV1" || !intent.Insert.valid() || intent.Insert.Storage == nil || !sameRestoreTarget(*intent.Insert.Storage, want) || !result.Succeeded || !iamValidUTC(result.Sent) || !iamValidUTC(result.Received) || result.Sent.Before(previous) || result.Received.Before(result.Sent) || result.Received.After(permit.ObservedAt) || original.TimeCreated.After(result.Sent) || copy.TimeCreated.Before(result.Sent.Add(-5*time.Minute)) || copy.TimeCreated.After(result.Received.Add(5*time.Minute)) || !s.historicalOwner(intent.Ownership, result.Sent) || decodeNetworkProviderJSON(result.Response, &reply) != nil || reply.Schema != "RestoreStorageV1" || !sameRestoreTarget(reply.restoreStorageTarget, want) || reply.Copy == nil || *reply.Copy != copy || len(reply.Created) != 0 || len(reply.Policy) != 0 || len(reply.Objects) != 0 || reply.Object != nil || reply.Content != "" {
			return fail()
		}
		previous = result.Received
	}
	if !metadata || total != listing.Bytes {
		return fail()
	}
	return append([]RestoreObject(nil), listing.Objects...), nil
}
