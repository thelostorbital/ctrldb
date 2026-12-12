// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

type maintenanceRecoveryBytesSDKFixture struct {
	client       *ReadClient
	history      *originalVMMaintenanceHistory
	input        hostoperation.PITRVerificationInput
	path, sdk    string
	home, dr     growthStorageSnapshot
	metadata     []byte
	payloadBytes int64
}

// Every descriptor corresponds to actual bytes served by the fake provider.
// Production metadata brackets, generation-pinned downloads, checksums and
// SHA-256 comparisons execute unchanged.
func newMaintenanceRecoveryBytesSDKFixture(t *testing.T) maintenanceRecoveryBytesSDKFixture {
	t.Helper()
	b, review, now := originalMaintenanceFixture(t)
	h, err := readOriginalVMMaintenanceHistory(b.source.directory, growthSourceJSON(t, review), now)
	if err != nil {
		t.Fatal(err)
	}
	f := growthReviewFixtureInputs{basis: b, now: now}
	c, path := growthControllerStorageSDK(t, f)
	c.evidenceTTL = 2 * time.Minute
	growthControllerProtectionSDK(t, f, path)
	return installMaintenanceRecoveryBytesSDK(t, c, h, path)
}

func installMaintenanceRecoveryBytesSDK(t *testing.T, c *ReadClient, h *originalVMMaintenanceHistory, path string) maintenanceRecoveryBytesSDKFixture {
	t.Helper()
	unlock, err := lockStorageFactoryState(path)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	b, review := h.basis, h.review
	raw, err := os.ReadFile(path)
	var state storageFactorySDKState
	if err != nil || json.Unmarshal(raw, &state) != nil {
		t.Fatal("provider fixture", err)
	}
	anchor := c.clock().UTC()
	r, source := b.recovery, b.source
	desired, err := host.RenderProvisionedPBMStorage(b.protection.Home.Configuration)
	if err != nil {
		t.Fatal(err)
	}
	target := r.storageTarget(source)
	metadata, _ := growthRecoveryMetadata(t, r.review, r.replica)
	home := growthStorageSnapshot{growthStorageTarget: target, Schema: "GrowthRecoveryStorageV1",
		BucketState: growthStorageBucket{Name: target.Bucket, ProjectNumber: target.ProjectNumber, Generation: target.Generation,
			Metageneration: "1", CreatedAt: target.CreatedAt}, Objects: append([]RestoreObject(nil), r.originalObjects...)}
	home, _, metadata, input, _, _, _, _, _ := currentMaintenanceRouteFrom(t, r, home, metadata, desired.SHA256(), anchor)
	drTarget, dr, _ := maintenanceDRFixture(t, h, anchor)
	for _, object := range home.Objects {
		if strings.Contains(object.Name, "/oplog/") && strings.HasPrefix(object.Name, target.Prefix+input.Completed.Name+"/") {
			copy := object
			copy.Bucket, copy.TimeCreated = drTarget.Bucket, anchor
			dr.Objects = append(dr.Objects, copy)
		}
	}
	slices.SortFunc(dr.Objects, func(a, b RestoreObject) int { return strings.Compare(a.Name, b.Name) })
	if state.GrowthReadReplies == nil {
		state.GrowthReadReplies = map[string]json.RawMessage{}
	}
	key := func(script string, target any) string {
		return backupHash([]byte(script)) + ":" + backupHash(growthSourceJSON(t, target))
	}
	var payloadBytes int64
	for _, list := range []growthStorageSnapshot{home, dr} {
		maintenanceSDKRetainedObjects(t, &state, list, c.clock().UTC())
		state.GrowthReadReplies[key(sdkGrowthStorageProgram, list.growthStorageTarget)] = growthSourceJSON(t, list)
		for _, object := range list.Objects {
			size, err := strconv.ParseInt(object.Size, 10, 64)
			if err != nil || size < 1 || size > 1<<20 {
				t.Fatal("fixture object size")
			}
			body := bytes.Repeat([]byte("x"), int(size))
			if strings.Contains(object.Name, "/pbmPitr/") {
				body = bytes.Clone(growthFixtureChunk)
			}
			if object.Name == target.Prefix+input.Completed.Name+".pbm.json" {
				body = bytes.Clone(metadata)
				request := restoreStorageTarget{Account: review.Account, Project: review.Project, Kind: "object", Bucket: list.Bucket,
					Prefix: list.Prefix, Name: object.Name, Generation: object.Generation}
				state.GrowthReadReplies[key(sdkRestoreStorageProgram, request)] = growthSourceJSON(t, restoreStorageReply{
					restoreStorageTarget: request, Schema: "RestoreStorageV1", Object: &object, Content: base64.StdEncoding.EncodeToString(body)})
			}
			if int64(len(body)) != size || pitrTestCRC(body) != object.CRC32C {
				t.Fatal("fixture descriptor does not describe its payload", object.Name)
			}
			pinned := objectURL(object.Bucket, object.Name) + "#" + object.Generation
			scriptResponse(t, state.SDK, "storage_cat_"+strings.ReplaceAll(pinned, "/", "_"), string(body), 0)
			wire := map[string]any{"bucket": object.Bucket, "name": object.Name, "generation": object.Generation,
				"metageneration": "1", "size": object.Size, "crc32c": object.CRC32C,
				"timeCreated": object.TimeCreated.Format(time.RFC3339Nano), "updated": object.TimeCreated.Format(time.RFC3339Nano)}
			scriptResponse(t, state.SDK, "storage_objects_describe_"+strings.ReplaceAll(objectURL(object.Bucket, object.Name), "/", "_"),
				string(growthSourceJSON(t, wire)), 0)
			payloadBytes += size
		}
	}
	if err := os.WriteFile(path, growthSourceJSON(t, state), 0600); err != nil {
		t.Fatal(err)
	}
	return maintenanceRecoveryBytesSDKFixture{c, h, input, path, state.SDK, home, dr, metadata, payloadBytes}
}

func TestMaintenanceRecoveryBridgeAndHomeDRBytesThroughSDK(t *testing.T) {
	for _, name := range []string{"none", "corrupt DR", "byte budget", "retained none", "retained corrupt DR", "retained byte budget"} {
		t.Run(name, func(t *testing.T) {
			fault := strings.TrimPrefix(name, "retained ")
			f := newMaintenanceRecoveryBytesSDKFixture(t)
			c, h, input := f.client, f.history, f.input
			// Generation-pinned byte downloads through the official client are
			// the only requests that ask for identity encoding; other fixture
			// reads of the same objects (the PBM configuration) are not route
			// downloads.
			var goDownloads atomic.Int64
			if c.googleIdentity != nil {
				base := c.googleIdentity.base
				c.googleIdentity.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.Query().Get("alt") == "media" && req.Header.Get("Accept-Encoding") == "identity" {
						goDownloads.Add(1)
					}
					return base.RoundTrip(req)
				})
			}
			verifier, err := c.NewPITRByteVerifier(h.review.Account, h.basis.protection.Home, h.basis.recovery.bucket, int64(len(growthFixtureChunk)))
			if err != nil {
				t.Fatal("bridge verifier", err)
			}
			pitr, err := verifier.VerifyPITRBytes(context.Background(), input)
			if err != nil || pitr.SHA256 != backupHash(growthFixtureChunk) || pitr.Size != int64(len(growthFixtureChunk)) || pitr.DecodedSize != input.Bridge.Size {
				t.Fatal("bridge provider bytes", err)
			}
			if fault == "corrupt DR" {
				for _, object := range f.dr.Objects {
					if object.Name == f.dr.Prefix+input.Bridge.File {
						pinned := objectURL(object.Bucket, object.Name) + "#" + object.Generation
						scriptResponse(t, f.sdk, "storage_cat_"+strings.ReplaceAll(pinned, "/", "_"), strings.Repeat("y", len(growthFixtureChunk)), 0)
					}
				}
			}
			limit := f.payloadBytes
			if fault == "byte budget" {
				limit--
			}
			var route OriginalVMMaintenanceRouteBytes
			if strings.HasPrefix(name, "retained ") {
				route, err = c.verifyOriginalVMMaintenanceRouteBytes(context.Background(), h, input, pitr, limit)
			} else {
				route, err = c.VerifyClaimedOriginalVMMaintenanceRouteBytes(context.Background(), OriginalVMMaintenanceClaimedRouteOptions{
					Directory: h.basis.source.directory, ReviewJSON: growthSourceJSON(t, h.review), Account: h.review.Account,
					Project: h.review.Project, Input: input, ByteReceipt: pitr,
				}, limit)
			}
			if fault == "none" {
				pitrRaw, _ := json.Marshal(pitr)
				if err != nil || !route.Matches(h.digest, input.SHA256(), backupHash(pitrRaw), c.clock().UTC()) ||
					route.Objects != len(f.home.Objects) || route.DownloadedBytes != f.payloadBytes {
					t.Fatal("full recovery route byte comparison", err, route.Objects, route.DownloadedBytes)
				}
			} else if err == nil || route != (OriginalVMMaintenanceRouteBytes{}) {
				t.Fatal("bad bytes or insufficient budget yielded recovery proof")
			}
			raw, err := os.ReadFile(f.path)
			var state storageFactorySDKState
			if err != nil || json.Unmarshal(raw, &state) != nil || len(state.Events) != 0 {
				t.Fatal("recovery verification mutated provider state", err)
			}
			log, err := os.ReadFile(filepath.Join(f.sdk, "commands.log"))
			if err != nil {
				t.Fatal(err)
			}
			wantDownloads := 1 + len(f.home.Objects)*2
			if fault == "byte budget" {
				wantDownloads = 1 // Bridge verified; full route refused before streaming.
			}
			// The emulator also logs official-client downloads it serves as the
			// legacy command, so the selected client's own count is authoritative.
			downloads := strings.Count(string(log), "storage cat ")
			if c.googleIdentity != nil {
				downloads = int(goDownloads.Load())
			}
			if fault != "corrupt DR" && downloads != wantDownloads {
				t.Fatal("incorrect generation-pinned download count", downloads, wantDownloads)
			}
		})
	}
}

func TestRetainedMaintenanceRouteBytesRejectsChangedHistoryBeforeProviderRead(t *testing.T) {
	f := newMaintenanceRecoveryBytesSDKFixture(t)
	c, h := f.client, f.history
	verifier, err := c.NewPITRByteVerifier(h.review.Account, h.basis.protection.Home, h.basis.recovery.bucket, f.input.Bridge.Size)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := verifier.VerifyPITRBytes(context.Background(), f.input)
	if err != nil {
		t.Fatal(err)
	}
	readFile := func(path string) []byte {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	providerBefore := readFile(f.path)
	logPath := filepath.Join(f.sdk, "commands.log")
	commandsBefore := readFile(logPath)
	for _, fault := range []string{"nil", "unsealed", "changed review", "source drift", "recovery drift", "expired", "canceled", "wrong receipt"} {
		t.Run(fault, func(t *testing.T) {
			copy := *h
			candidate, proof := &copy, receipt
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			clock := c.clock
			t.Cleanup(func() { c.clock = clock })
			switch fault {
			case "nil":
				candidate = nil
			case "unsealed":
				copy.validatedReview = [32]byte{}
			case "changed review":
				copy.review.Project = "other-project"
			case "source drift", "recovery drift":
				name := "deployment-host-volume-" + h.review.ApplyOperationID + ".receipt.json"
				if fault == "recovery drift" {
					name = "deployment-operation-" + h.review.RecoveryOperationID + ".deployment-terminal-result.json"
				}
				path := filepath.Join(h.basis.source.directory.Path(), name)
				original := readFile(path)
				t.Cleanup(func() {
					if err := os.WriteFile(path, original, 0600); err != nil {
						t.Error(err)
					}
				})
				if err := os.WriteFile(path, []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
			case "expired":
				c.clock = func() time.Time { return h.review.ValidUntil }
			case "canceled":
				cancel()
			case "wrong receipt":
				proof.InputSHA256 = strings.Repeat("f", 64)
			}
			if result, err := c.verifyOriginalVMMaintenanceRouteBytes(ctx, candidate, f.input, proof, f.payloadBytes); err == nil || result != (OriginalVMMaintenanceRouteBytes{}) {
				t.Fatal("invalid retained input yielded a route proof")
			}
			if !bytes.Equal(providerBefore, readFile(f.path)) || !bytes.Equal(commandsBefore, readFile(logPath)) {
				t.Fatal("invalid retained input dispatched provider work")
			}
		})
	}
}
