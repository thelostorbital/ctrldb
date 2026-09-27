// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

type storageFactorySDKState struct {
	SDK, Fault            string
	ClockStart, WallStart time.Time
	Guard                 json.RawMessage
	Buckets               map[string]json.RawMessage
	Created               map[string]bool
	Owner                 map[string]any
	Lock                  map[string]any
	Events                []string
}

// Child of the ordinary SDK process boundary. This uses the already-built Go
// test binary rather than adding Python/jq dependencies. It simulates provider
// replies only; approval, permission parsing, admission, journals, controllers
// and original-creation custody all remain production code.
func TestStorageFactorySDKHelper(t *testing.T) {
	index := -1
	for i, v := range os.Args {
		if v == "--storage-factory-sdk" {
			index = i
			break
		}
	}
	if index < 0 {
		return
	}
	if len(os.Args) != index+8 {
		os.Exit(90)
	}
	path := os.Args[index+1]
	args := os.Args[index+2:]
	if args[0] != "-I" || args[1] != "-S" || args[2] != "-c" {
		os.Exit(91)
	}
	var state storageFactorySDKState
	raw, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(raw, &state) != nil {
		os.Exit(92)
	}
	payload := []byte(args[5])
	var output any
	persist := func() {
		raw, err := json.Marshal(state)
		if err != nil || os.WriteFile(path, raw, 0600) != nil {
			os.Exit(93)
		}
	}
	switch args[3] {
	case sdkIdentitySnapshotProgram:
		var request sdkIdentitySnapshotTarget
		if json.Unmarshal(payload, &request) != nil {
			os.Exit(94)
		}
		output = json.RawMessage(identitySnapshotFixture)
		if request.Guard != nil {
			output = map[string]any{"identity": output, "guard": state.Guard}
		}
	case sdkProjectIAMProgram:
		var request ProjectIAMRequest
		if json.Unmarshal(payload, &request) != nil {
			os.Exit(94)
		}
		output = json.RawMessage(strings.Replace(projectIAMResult("CAN_ACCESS", "GRANTED", "NOT_DENIED", "ALLOWED"), "compute.networks.create", request.Permission, 1))
	case sdkBucketNameInventoryProgram:
		var request bucketNameInventoryTarget
		if json.Unmarshal(payload, &request) != nil || state.Created[request.Name] {
			os.Exit(95)
		}
		output = map[string]any{"schema": "BucketNameInventoryV1", "account": request.Account, "project": request.Project, "projectNumber": request.ProjectNumber, "name": request.Name, "live": []any{}, "softDeleted": []any{}}
	case controlBucketInsertProgram:
		var request sdkControlBucketInsertTarget
		var body provisionedControlBucketBody
		if json.Unmarshal(payload, &request) != nil || json.Unmarshal(request.Body, &body) != nil || state.Created[body.Name] || state.Buckets[body.Name] == nil {
			os.Exit(95)
		}
		state.Created[body.Name] = true
		state.Events = append(state.Events, "bucket:"+body.Name)
		persist()
		output = state.Buckets[body.Name]
		if state.Fault == "uncertain-control" && len(state.Created) == 2 {
			_, _ = os.Stdout.Write(output.(json.RawMessage))
			os.Exit(23)
		}
	case sdkIAMContextBatchProgram:
		var request sdkIAMContextBatchTarget
		if json.Unmarshal(payload, &request) != nil {
			os.Exit(94)
		}
		rows := []json.RawMessage{}
		for _, probe := range request.Probes {
			overall, allow, deny := "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED"
			if probe.Permission == "storage.buckets.delete" || probe.Permission == "resourcemanager.projects.delete" {
				overall, deny = "CANNOT_ACCESS", "DENY_ACCESS_STATE_DENIED"
			}
			if state.Fault == "owner-permission" && probe.Permission == "storage.objects.create" {
				overall, allow = "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED"
			}
			rows = append(rows, json.RawMessage(iamContextFixture(t, sdkIAMContextTarget{Account: request.Account, Project: request.Project, ProjectNumber: request.ProjectNumber, Probe: probe}, overall, allow, deny, "PAB_ACCESS_STATE_ALLOWED")))
		}
		output = rows
	case deploymentLockInsertProgram:
		var request sdkDeploymentLockInsertTarget
		if json.Unmarshal(payload, &request) != nil || !state.Created[request.Bucket] {
			os.Exit(95)
		}
		isLock := strings.HasPrefix(request.Object, "locks/")
		if !isLock && (state.Owner != nil || request.ExpectedGeneration != 0) {
			os.Exit(95)
		}
		previous := uint64(0)
		if isLock && state.Lock != nil {
			previous, err = strconv.ParseUint(state.Lock["generation"].(string), 10, 64)
			if err != nil {
				os.Exit(95)
			}
		}
		if isLock && request.ExpectedGeneration != previous {
			os.Exit(95)
		}
		var checksum struct {
			CRC string `json:"crc32c"`
		}
		_ = json.Unmarshal(payload, &checksum)
		generation := "124"
		event := "owner"
		created := fixedClock()
		if isLock {
			generation = "125"
			event = "lock"
			if previous != 0 {
				generation = strconv.FormatUint(previous+1, 10)
				event = "renew"
			}
			record, err := control.ParseLockRecordV2(request.Content)
			if err != nil || record.State != control.LockStateHeld {
				os.Exit(95)
			}
			created = *record.HeartbeatAt
			if !state.WallStart.IsZero() {
				created = state.ClockStart.Add(time.Since(state.WallStart) / 10)
			}
		}
		metadata := map[string]any{"bucket": request.Bucket, "name": request.Object, "generation": generation, "metageneration": "1", "size": strconv.Itoa(len(request.Content)), "crc32c": checksum.CRC, "timeCreated": created.Format(time.RFC3339Nano), "contentType": "application/json"}
		if isLock {
			state.Lock = metadata
		} else {
			state.Owner = metadata
		}
		state.Events = append(state.Events, event)
		persist()
		output = metadata
		pinned := objectURL(request.Bucket, request.Object) + "#" + generation
		scriptResponse(t, state.SDK, "storage_cat_"+strings.ReplaceAll(pinned, "/", "_"), string(request.Content), 0)
	case sdkRecordReadProgram:
		var request sdkRecordReadTarget
		if json.Unmarshal(payload, &request) != nil {
			os.Exit(94)
		}
		metadata := state.Owner
		if strings.HasPrefix(request.Object, "locks/") {
			metadata = state.Lock
		}
		if metadata == nil {
			output = []any{}
			break
		}
		if metadata["bucket"] != request.Bucket || metadata["name"] != request.Object {
			os.Exit(95)
		}
		row := map[string]any{}
		for k, v := range metadata {
			row[k] = v
		}
		row["crc32c_hash"] = row["crc32c"]
		delete(row, "crc32c")
		delete(row, "contentType")
		output = []any{row}
	default:
		os.Exit(96)
	}
	encoded, err := json.Marshal(output)
	if err != nil {
		os.Exit(97)
	}
	_, _ = os.Stdout.Write(encoded)
	os.Exit(0)
}

func TestApprovedStorageFactoryRunsConcreteGateThroughSDK(t *testing.T) {
	p, parts, _, at := deploymentCostPartsFixture(t, 2592000)
	cost, err := parts.Review(p, 2592000, at)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := p.Review(at)
	guard := deletionGuardFixture(t)
	a, err := control.PrepareDeploymentStorageApproval(p, "op-1111111111111111", r.Account, r.Project, r.DocumentSHA256, cost, backupHash(cost), control.DeploymentStorageConsent{GuardPolicy: guard.Original, GuardSHA256: backupHash(guard.Original), RetainBootstrapBuckets: true, TrustGuardAdministrators: true}, at)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"none", "ownership", "owner-permission", "uncertain-control"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, _, _, wire := deploymentControlAccessFixture(t)
			c.clock = func() time.Time { return at }
			c.evidenceTTL = 2 * time.Minute
			state := storageFactorySDKState{SDK: sdk, Fault: fault, Guard: guard.Original, Buckets: map[string]json.RawMessage{}, Created: map[string]bool{}}
			audit, _ := p.AuditBucketRequest(at)
			bucket, _ := p.ControlBucketRequest(at)
			names := []string{}
			for i, bodyRaw := range []json.RawMessage{audit.Body, bucket.Body} {
				var body provisionedControlBucketBody
				if json.Unmarshal(bodyRaw, &body) != nil {
					t.Fatal("body")
				}
				names = append(names, body.Name)
				wire["name"], wire["labels"], wire["generation"], wire["metageneration"] = body.Name, body.Labels, strconv.Itoa(123456789+i), "1"
				wire["timeCreated"], wire["updated"] = at.Format(time.RFC3339Nano), at.Format(time.RFC3339Nano)
				wire["softDeletePolicy"] = map[string]any{"retentionDurationSeconds": body.SoftDeletePolicy.RetentionDurationSeconds, "effectiveTime": at.Format(time.RFC3339Nano)}
				state.Buckets[body.Name] = marshalAuditCustody(t, wire)
				scriptResponse(t, sdk, "storage_buckets_describe_gs:__"+body.Name, string(state.Buckets[body.Name]), 0)
			}
			scriptResponse(t, sdk, "iam_policies_get_"+guard.PolicyID, string(guard.Original), 0)
			scriptResponse(t, sdk, "services_list", `[{"config":{"name":"storage.googleapis.com"},"state":"ENABLED"},{"config":{"name":"policytroubleshooter.googleapis.com"},"state":"ENABLED"}]`, 0)
			path := filepath.Join(t.TempDir(), "provider.json")
			if os.WriteFile(path, marshalAuditCustody(t, state), 0600) != nil {
				t.Fatal("state")
			}
			executable, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
			python := filepath.Join(t.TempDir(), "python")
			script := "#!/bin/sh\nexport GORACE=atexit_sleep_ms=0\nexec " + quote(executable) + " -test.run='^TestStorageFactorySDKHelper$' -- --storage-factory-sdk " + quote(path) + " \"$@\"\n"
			if err := os.WriteFile(python, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			info, _ := os.Stat(python)
			runtime := sdkRuntime{root: filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable)), python: python, pythonInfo: info}
			scriptResponse(t, sdk, "info", string(marshalAuditCustody(t, map[string]any{"basic": map[string]string{"python_location": python, "version": "586.0.0"}, "installation": map[string]string{"sdk_root": runtime.root}})), 0)
			local, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if os.Chmod(local, 0700) != nil {
				t.Fatal("mode")
			}
			directory, err := control.NewStateDirectory(local)
			if err != nil {
				t.Fatal(err)
			}
			holder := control.BootstrapHolderV1{Account: r.Account, WorkstationID: "ws-" + strings.Repeat("a", 32), Hostname: "example-host", PID: 123, SessionID: strings.Repeat("b", 32)}
			value, err := createApprovedDeploymentStorage(context.Background(), c, runtime, a, parts, 2592000, directory, holder)
			raw, readErr := os.ReadFile(path)
			if readErr != nil || json.Unmarshal(raw, &state) != nil {
				t.Fatal("read state")
			}
			want := []string{"bucket:" + names[0], "owner", "bucket:" + names[1]}
			if fault == "owner-permission" {
				want = want[:1]
			}
			if fmt.Sprint(state.Events) != fmt.Sprint(want) {
				t.Fatal("provider events", state.Events, "error", err)
			}
			if fault == "none" || fault == "ownership" {
				if err != nil {
					t.Fatal("factory", err)
				}
				original, e := controlSubmissionFromCreation(value.JSON(), a, at)
				if e != nil || original.original.Generation != 123456790 {
					t.Fatal("custody", e)
				}
				if fault == "ownership" {
					// The original acquisition and binding share provider time. Provider
					// fixture clock advances slowly to keep the separate observation
					// window live while waiting for the real automatic ticker.
					start := time.Now().UTC()
					state.ClockStart, state.WallStart = at, start
					if err := os.WriteFile(path, marshalAuditCustody(t, state), 0600); err != nil {
						t.Fatal(err)
					}
					c.clock = func() time.Time { return at.Add(time.Since(start) / 10) }
					manager, binding, err := acquireApprovedStorageOwnership(context.Background(), value, runtime, holder, "0.1.1")
					if err != nil {
						t.Fatal("ownership factory", err)
					}
					defer func() {
						if err := manager.Stop(context.Background()); err != nil {
							t.Error("stop", err)
						}
					}()
					first, _, _, err := manager.Snapshot(context.Background())
					if err != nil || first.Record.Client.HeartbeatSequence < 2 {
						t.Fatal("bound renewal", err)
					}
					// Quote expiry cannot prevent maintenance of the original live lease.
					value.gate.mu.Lock()
					value.gate.until = at.Add(-time.Nanosecond)
					value.gate.mu.Unlock()
					deadline := time.Now().Add(50 * time.Second)
					var renewed control.BootstrapLockHandleV2
					for time.Now().Before(deadline) {
						renewed, _, _, err = manager.Snapshot(context.Background())
						if err != nil {
							t.Fatal("automatic heartbeat", err)
						}
						if renewed.Record.Client.HeartbeatSequence > first.Record.Client.HeartbeatSequence {
							break
						}
						time.Sleep(100 * time.Millisecond)
					}
					if renewed.Record.Client.HeartbeatSequence <= first.Record.Client.HeartbeatSequence || renewed.Record.AcquisitionID != first.Record.AcquisitionID || renewed.Descriptor.Generation <= first.Descriptor.Generation {
						t.Fatal("automatic renewal missing or changed acquisition")
					}
					evidence, err := binding.Observe(context.Background())
					if err != nil || evidence.Record().AcquisitionID != first.Record.AcquisitionID {
						t.Fatal("continuous observation", err)
					}
					// A provider-side guard mismatch must poison continuity. It cannot
					// trigger a new acquisition, retry, release or resource mutation.
					raw, err := os.ReadFile(path)
					if err != nil || json.Unmarshal(raw, &state) != nil {
						t.Fatal("guard fixture")
					}
					writesBeforeLoss := append([]string(nil), state.Events...)
					state.Guard = json.RawMessage(`{"invalid":"guard"}`)
					if err := os.WriteFile(path, marshalAuditCustody(t, state), 0600); err != nil {
						t.Fatal(err)
					}
					for i := 0; i < 2; i++ {
						if _, err := binding.Observe(context.Background()); err == nil {
							t.Fatal("lost guard accepted")
						}
					}
					if err := manager.Stop(context.Background()); err != nil {
						t.Fatal(err)
					}
					raw, err = os.ReadFile(path)
					if err != nil || json.Unmarshal(raw, &state) != nil {
						t.Fatal("final state")
					}
					if fmt.Sprint(state.Events) != fmt.Sprint(writesBeforeLoss) || len(state.Events) < len(want)+4 || fmt.Sprint(state.Events[:len(want)+1]) != fmt.Sprint(append(want, "lock")) {
						t.Fatal("unexpected writes", state.Events)
					}
					for _, event := range state.Events[len(want)+1:] {
						if event != "renew" {
							t.Fatal("unplanned write", event)
						}
					}
					return
				}
				store, gate, e := newApprovedDeploymentLockStore(value, runtime)
				if e != nil {
					t.Fatal("lock factory", e)
				}
				if _, _, e := gate.RevalidateDeploymentOwnership(context.Background(), a); e != nil {
					t.Fatal("ownership admission", e)
				}
				if _, e := store.ReadExact(context.Background()); !errors.Is(e, control.ErrObjectNotFound) {
					t.Fatal("initial lock absence", e)
				}
				held, e := store.CreateHeld(context.Background(), approvedStoreRecord(t, a, at))
				if e != nil {
					t.Fatal("lock acquisition", e)
				}
				if held.Descriptor.Generation != 125 {
					t.Fatal("lock generation")
				}
				// Expire only the admission's price deadline. A verified owned
				// lock read must still check current identity/guard/permissions.
				value.gate.until = at.Add(-time.Nanosecond)
				observed, e := store.ReadExact(context.Background())
				if e != nil || observed.Descriptor != held.Descriptor {
					t.Fatal("owned read after cost deadline", e)
				}
				// Releasing without terminal records/quiescence must fail before dispatch.
				released, e := control.ReleasedLockRecordV2(held.Record, "0.1.1")
				if e != nil {
					t.Fatal(e)
				}
				if _, e := store.CompareAndSwap(context.Background(), held.Descriptor.Generation, released); e == nil {
					t.Fatal("unverified release admitted")
				}
				raw, e = os.ReadFile(path)
				if e != nil || json.Unmarshal(raw, &state) != nil {
					t.Fatal("final provider state")
				}
				if fmt.Sprint(state.Events) != fmt.Sprint(append(want, "lock")) {
					t.Fatal("unplanned writes", state.Events)
				}

			} else {
				if err == nil || len(value.JSON()) != 0 {
					t.Fatal("failure admitted")
				}
				if fault == "uncertain-control" {
					var response interface{ OriginalResponse() []byte }
					if !errors.As(err, &response) || !bytes.Equal(response.OriginalResponse(), state.Buckets[names[1]]) {
						t.Fatal("uncertain response lost", err)
					}
				}
			}
		})
	}
}
