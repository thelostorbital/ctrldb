// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
)

func maintenanceDRFixture(t *testing.T, h *originalVMMaintenanceHistory, now time.Time) (growthStorageTarget, growthStorageSnapshot, []byte) {
	t.Helper()
	s, r := h.basis.source, h.basis.recovery
	bucket, err := s.originalBackupBucket("dr-backup")
	if err != nil {
		t.Fatal(err)
	}
	target := growthStorageTarget{retentionStorageTarget: retentionStorageTarget{Account: s.inputs.Account, Project: s.inputs.Project,
		ProjectNumber: s.number, Bucket: bucket.Identity.Name, Generation: "123", CreatedAt: bucket.TimeCreated.Format(time.RFC3339Nano)},
		Prefix: strings.TrimSuffix(r.review.Source.Prefix, "/") + "/"}
	objects := append([]RestoreObject(nil), r.originalObjects...)
	for i := range objects {
		objects[i].Bucket = target.Bucket
		objects[i].TimeCreated = now
	}
	slices.SortFunc(objects, func(a, b RestoreObject) int { return strings.Compare(a.Name, b.Name) })
	snapshot := growthStorageSnapshot{growthStorageTarget: target, Schema: "GrowthRecoveryStorageV1",
		BucketState: growthStorageBucket{Name: target.Bucket, ProjectNumber: target.ProjectNumber, Generation: target.Generation,
			Metageneration: "1", CreatedAt: target.CreatedAt}, Objects: objects}
	metadata, _ := growthRecoveryMetadata(t, r.review, r.replica)
	if _, err := parseGrowthStorage(growthSourceJSON(t, snapshot), target, now); err != nil {
		t.Fatal(err)
	}
	return target, snapshot, metadata
}

func originalMaintenanceRecoveryFixture(t *testing.T) (*originalVMMaintenanceHistory, diskGrowthProtection, diskGrowthAvailability, time.Time) {
	t.Helper()
	basis, review, now := originalMaintenanceFixture(t)
	h, err := readOriginalVMMaintenanceHistory(basis.source.directory, growthSourceJSON(t, review), now)
	if err != nil {
		t.Fatal(err)
	}
	protection, err := observeGrowthProtection(context.Background(), basis.source, func() time.Time { return now }, 40*time.Second, func(_ context.Context, account string, request BackupConfigurationRequest) (BackupAccessObservation, error) {
		binding, err := backupConfigurationRequestBinding(request)
		raw := []byte(`{"synthetic":"maintenance-access"}`)
		return BackupAccessObservation{data: raw, hash: backupHash(raw), requestSHA256: binding, account: account, observedAt: now, validUntil: now.Add(time.Minute)}, err
	})
	if err != nil {
		t.Fatal(err)
	}
	r := basis.recovery
	target := r.storageTarget(basis.source)
	snapshot := growthStorageSnapshot{growthStorageTarget: target, Schema: "GrowthRecoveryStorageV1", BucketState: growthStorageBucket{Name: target.Bucket, Generation: target.Generation, ProjectNumber: target.ProjectNumber, Metageneration: "1", CreatedAt: target.CreatedAt}, Objects: append([]RestoreObject(nil), r.originalObjects...)}
	metadata, _ := growthRecoveryMetadata(t, r.review, r.replica)
	available, err := observeGrowthAvailability(context.Background(), basis.source, r, func() time.Time { return now }, 40*time.Second, growthAvailabilityReads{
		storage:  func(context.Context, growthStorageTarget) (growthStorageSnapshot, error) { return snapshot, nil },
		metadata: func(context.Context, RestoreObject) ([]byte, error) { return bytes.Clone(metadata), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return h, protection, available, now
}

// pinnedRecoverySDK is the recovery read's emulated provider: the home
// backup listing and metadata object, protection, and the DR copy's listing
// and metadata object, with the keys under which each read is counted.
func pinnedRecoverySDK(t *testing.T) (*ReadClient, *originalVMMaintenanceHistory, string, storageFactorySDKState, string, string, string, string) {
	t.Helper()
	basis, review, now := originalMaintenanceFixture(t)
	h, err := readOriginalVMMaintenanceHistory(basis.source.directory, growthSourceJSON(t, review), now)
	if err != nil {
		t.Fatal(err)
	}
	f := growthReviewFixtureInputs{basis: basis, now: now}
	c, path := growthControllerStorageSDK(t, f)
	growthControllerProtectionSDK(t, f, path)
	raw, err := os.ReadFile(path)
	var state storageFactorySDKState
	if err != nil || json.Unmarshal(raw, &state) != nil {
		t.Fatal("provider state", err)
	}
	state.GrowthReadReplies = map[string]json.RawMessage{}
	if err := os.WriteFile(path, growthSourceJSON(t, state), 0600); err != nil {
		t.Fatal(err)
	}
	listingKey, objectKey := growthControllerRecoverySDK(t, f, path)
	drTarget, drSnapshot, drMetadata := maintenanceDRFixture(t, h, now)
	raw, err = os.ReadFile(path)
	if err != nil || json.Unmarshal(raw, &state) != nil {
		t.Fatal("provider state", err)
	}
	drListingKey := backupHash([]byte(sdkGrowthStorageProgram)) + ":" + backupHash(growthSourceJSON(t, drTarget))
	state.GrowthReadReplies[drListingKey] = growthSourceJSON(t, drSnapshot)
	var drObject RestoreObject
	for _, object := range drSnapshot.Objects {
		if object.Name == h.basis.recovery.review.Backup.MetadataObject {
			drObject = object
		}
	}
	drRequest := restoreStorageTarget{Account: h.review.Account, Project: h.review.Project, Kind: "object", Bucket: drTarget.Bucket,
		Prefix: drTarget.Prefix, Name: drObject.Name, Generation: drObject.Generation}
	drObjectKey := backupHash([]byte(sdkRestoreStorageProgram)) + ":" + backupHash(growthSourceJSON(t, drRequest))
	state.GrowthReadReplies[drObjectKey] = growthSourceJSON(t, restoreStorageReply{restoreStorageTarget: drRequest, Schema: "RestoreStorageV1", Object: &drObject, Content: base64.StdEncoding.EncodeToString(drMetadata)})
	if err := os.WriteFile(path, growthSourceJSON(t, state), 0600); err != nil {
		t.Fatal(err)
	}
	return c, h, path, state, listingKey, objectKey, drListingKey, drObjectKey
}

// The recovery read at live provider speed: the provider check before a
// restart's stop repeats it, and it decides most of that check's minutes.
func TestOriginalVMMaintenanceRecoveryReadWithLiveTimingsThroughSDK(t *testing.T) {
	// The fixture is built at once; only the read runs at live speed, with
	// the production evidence lifetime the restart uses.
	c, h, _, _, _, _, _, _ := pinnedRecoverySDK(t)
	c.evidenceTTL = observation.MaxEvidenceLifetime
	withLiveTimings(t)
	started := time.Now()
	result, err := c.readOriginalVMMaintenanceRecovery(context.Background(), h)
	t.Log("recovery read elapsed:", time.Since(started).Round(time.Second))
	if err != nil || !result.current(h, c.clock().UTC()) {
		t.Fatal("recovery read at live speed", err)
	}
}

func TestOriginalVMMaintenanceRecoveryUsesPinnedSDKReads(t *testing.T) {
	c, h, path, state, listingKey, objectKey, drListingKey, drObjectKey := pinnedRecoverySDK(t)
	result, err := c.readOriginalVMMaintenanceRecovery(context.Background(), h)
	if err != nil || !result.current(h, c.clock().UTC()) {
		t.Fatal("concrete recovery and protection reads", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(raw, &state) != nil || len(state.Events) != 0 || state.GrowthReadCounts[listingKey] != 2 || state.GrowthReadCounts[objectKey] != 1 || state.GrowthReadCounts[drListingKey] != 2 || state.GrowthReadCounts[drObjectKey] != 1 {
		t.Fatal("unexpected provider writes or incomplete bracketed reads", err)
	}
	// A listing the provider cannot serve: the reply stays visible to the
	// emulated bucket and listing routes, but no longer under the closed
	// target production asks for, so the provider fails that request.
	unavailable := func(key string) func() {
		reply := state.GrowthReadReplies[key]
		delete(state.GrowthReadReplies, key)
		state.GrowthReadReplies[key+":unavailable"] = reply
		return func() {
			delete(state.GrowthReadReplies, key+":unavailable")
			state.GrowthReadReplies[key] = reply
		}
	}
	restore := unavailable(listingKey)
	if err := os.WriteFile(path, growthSourceJSON(t, state), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.readOriginalVMMaintenanceRecovery(context.Background(), h); err == nil {
		t.Fatal("missing rehearsed backup listing accepted")
	}
	restore()
	unavailable(drListingKey)
	if err := os.WriteFile(path, growthSourceJSON(t, state), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.readOriginalVMMaintenanceRecovery(context.Background(), h); err == nil {
		t.Fatal("missing DR listing accepted")
	}
}

func TestOriginalVMMaintenanceRecoveryRequiresCurrentRouteAndProtection(t *testing.T) {
	h, originalProtection, originalAvailability, now := originalMaintenanceRecoveryFixture(t)
	drTarget, originalDR, originalMetadata := maintenanceDRFixture(t, h, now)
	for _, fault := range []string{
		"none", "nil history", "canceled", "expired review", "protection error", "availability error", "expiry during protection", "expiry during availability", "clock reversal",
		"protection source", "protection request", "protection access", "protection future", "protection expired", "protection beyond access",
		"availability source", "availability recovery", "availability future", "availability expired", "availability beyond rehearsal", "missing files", "wrong base", "wrong point", "wrong metadata", "foreign bucket", "foreign project", "foreign generation", "foreign creation", "tampered history",
		"dr error", "dr missing", "dr wrong bucket", "dr wrong generation", "dr wrong checksum", "dr malformed object generation", "dr metadata error", "dr metadata changed", "dr second missing", "dr second drift", "dr clock reversal", "dr expired",
	} {
		t.Run(fault, func(t *testing.T) {
			at := now
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			history := h
			protection := originalProtection
			availability := originalAvailability
			dr := originalDR
			metadata := bytes.Clone(originalMetadata)
			if fault == "nil history" {
				history = nil
			}
			if fault == "canceled" {
				cancel()
			}
			if fault == "expired review" {
				at = h.review.ValidUntil
			}
			calls := 0
			reads := vmMaintenanceRecoveryReads{
				protection: func(context.Context) (diskGrowthProtection, error) {
					calls++
					switch fault {
					case "protection error":
						return diskGrowthProtection{}, errors.New("unavailable")
					case "expiry during protection":
						at = now.Add(time.Minute)
					case "protection source":
						protection.SourceSHA256 = ""
					case "protection request":
						protection.RequestSHA256 = ""
					case "protection access":
						protection.Access.hash = ""
					case "protection future":
						protection.ObservedAt = now.Add(time.Second)
					case "protection expired":
						protection.ValidUntil = now
					case "protection beyond access":
						protection.ValidUntil = now.Add(2 * time.Minute)
					}
					return protection, nil
				},
				availability: func(context.Context) (diskGrowthAvailability, error) {
					calls++
					switch fault {
					case "availability error":
						return diskGrowthAvailability{}, errors.New("unavailable")
					case "expiry during availability":
						at = now.Add(time.Minute)
					case "clock reversal":
						at = now.Add(-time.Second)
					case "availability source":
						availability.SourceSHA256 = ""
					case "availability recovery":
						availability.RecoverySHA256 = ""
					case "availability future":
						availability.ObservedAt = now.Add(time.Second)
					case "availability expired":
						availability.ValidUntil = now
					case "availability beyond rehearsal":
						availability.ValidUntil = h.basis.recovery.validUntil.Add(time.Second)
					case "missing files":
						availability.Route.Files = nil
					case "wrong base":
						availability.Route.Base.Seconds++
					case "wrong point":
						availability.Route.Point++
					case "wrong metadata":
						availability.Route.MetadataSHA256 = ""
					case "foreign bucket":
						availability.Route.Bucket.Name = "foreign"
					case "foreign project":
						availability.Route.Bucket.ProjectNumber = "123"
					case "foreign generation":
						availability.Route.Bucket.Generation = "999999"
					case "foreign creation":
						availability.Route.Bucket.CreatedAt = now.Format(time.RFC3339Nano)
					case "tampered history":
						history.review.EnrollmentSHA256 = ""
					}
					return availability, nil
				},
				drStorage: func(_ context.Context, target growthStorageTarget) (growthStorageSnapshot, error) {
					calls++
					if target != drTarget {
						t.Fatal("unreviewed DR target")
					}
					if fault == "dr error" {
						return growthStorageSnapshot{}, errors.New("unavailable")
					}
					copy := dr
					copy.Objects = append([]RestoreObject(nil), dr.Objects...)
					if fault == "dr second missing" && calls == 5 {
						copy.Objects = copy.Objects[1:]
					}
					if fault == "dr second drift" && calls == 5 {
						copy.BucketState.Metageneration = "2"
					}
					switch fault {
					case "dr missing":
						copy.Objects = copy.Objects[1:]
					case "dr wrong bucket":
						copy.BucketState.Name = "foreign"
					case "dr wrong generation":
						copy.BucketState.Generation = "999"
					case "dr wrong checksum":
						copy.Objects[0].CRC32C = "AAAAAA=="
					case "dr malformed object generation":
						copy.Objects[0].Generation = "invalid"
					case "dr clock reversal":
						at = now.Add(-time.Second)
					case "dr expired":
						at = now.Add(time.Minute)
					}
					return copy, nil
				},
				drMetadata: func(_ context.Context, object RestoreObject) ([]byte, error) {
					calls++
					if object.Name != h.basis.recovery.review.Backup.MetadataObject || object.Bucket != drTarget.Bucket {
						t.Fatal("wrong DR metadata target")
					}
					if fault == "dr metadata error" {
						return nil, errors.New("unavailable")
					}
					if fault == "dr metadata changed" {
						metadata[0] ^= 1
					}
					return metadata, nil
				},
			}
			got, err := observeOriginalVMMaintenanceRecovery(ctx, history, func() time.Time { return at }, time.Minute, reads)
			if fault == "none" {
				if err != nil || !got.current(h, now) || got.current(h, got.validUntil) || got.historyDigest != h.digest || got.validUntil != now.Add(40*time.Second) || calls != 5 {
					t.Fatal("incomplete original maintenance recovery", got, err)
				}
			} else if err == nil || got.current(h, now) {
				t.Fatal("unmatched maintenance recovery accepted", got, calls)
			}
			if (fault == "nil history" || fault == "canceled" || fault == "expired review") && calls != 0 {
				t.Fatal("invalid history caused provider reads")
			}
		})
	}
}
