// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

func policyInsertFixture(t *testing.T) ([]sdkDeploymentPolicyInsertTarget, time.Time) {
	t.Helper()
	_, _, a, original, _ := deploymentControlAccessFixture(t)
	at := fixedClock()
	seeds, err := control.DeploymentPolicySeedObjects(a, 123, at)
	if err != nil {
		t.Fatal(err)
	}
	targets := make([]sdkDeploymentPolicyInsertTarget, len(seeds))
	for i, seed := range seeds {
		targets[i] = sdkDeploymentPolicyInsertTarget{Approval: a, EstimatedRunMicros: 123, Bucket: original.Identity.Name, Object: seed.Name.String(), Content: seed.Content}
	}
	return targets, at
}
func TestDeploymentPolicyInsertAllowsOnlyExactInitialApprovedSeeds(t *testing.T) {
	targets, at := policyInsertFixture(t)
	for _, good := range targets {
		raw, err := good.requestJSON(at)
		if err != nil {
			t.Fatal(err)
		}
		var wire struct {
			Account, Project, Bucket, Object, CRC32C string
			ExpectedGeneration                       *uint64
			Content                                  []byte
		}
		if json.Unmarshal(raw, &wire) != nil || wire.ExpectedGeneration == nil || *wire.ExpectedGeneration != 0 || wire.Account != good.Approval.Scope().Account || wire.Project != good.Approval.Scope().Project || wire.Bucket != good.Bucket || wire.Object != good.Object || !bytes.Equal(wire.Content, good.Content) || wire.CRC32C == "" {
			t.Fatal("wrong create-only request")
		}
		for _, fault := range []string{"bucket", "name", "lock", "other seed", "content", "actor", "plan", "estimate", "negative", "empty", "duplicate", "unknown", "trailing", "expired", "before", "zero"} {
			t.Run(good.Object+"/"+fault, func(t *testing.T) {
				target, now := good, at
				switch fault {
				case "bucket":
					target.Bucket = "foreign-control"
				case "name":
					target.Object = "policy/foreign/cost-ceiling.json"
				case "lock":
					target.Object = "locks/" + good.Approval.Scope().Environment + ".json"
				case "other seed":
					target.Object = "adoption/" + good.Approval.Scope().Environment + ".json"
				case "content":
					target.Content = []byte(`{}`)
				case "actor", "plan", "unknown":
					var record map[string]any
					if json.Unmarshal(good.Content, &record) != nil {
						t.Fatal("fixture")
					}
					key, value := "extra", "synthetic"
					if fault == "actor" {
						key, value = "approvedBy", "foreign@example.invalid"
					}
					if fault == "plan" {
						key, value = "planId", "plan-2222222222222222"
					}
					record[key] = value
					target.Content, _ = json.Marshal(record)
				case "estimate":
					if strings.HasSuffix(target.Object, "manifest-approved.json") {
						target.EstimatedRunMicros = 1 << 62
					} else {
						target.EstimatedRunMicros++
					}
				case "negative":
					target.EstimatedRunMicros = -1
				case "empty":
					target.Content = nil
				case "duplicate":
					target.Content = append([]byte(`{"schema":"duplicate",`), good.Content[1:]...)
				case "trailing":
					target.Content = append(bytes.Clone(good.Content), '\n')
				case "expired":
					now = target.Approval.ValidUntil()
				case "before":
					now = at.Add(-time.Second)
				case "zero":
					target.Approval = control.DeploymentApproval{}
				}
				if got, err := target.requestJSON(now); err == nil || got != nil {
					t.Fatal("unsafe request admitted", fault)
				}
			})
		}
	}
}
func TestDeploymentPolicyInsertPinsTransportAndKeepsOriginalResponse(t *testing.T) {
	targets, at := policyInsertFixture(t)
	for _, target := range targets {
		t.Run(target.Object, func(t *testing.T) {
			boundary := mustProcessBoundary(t, helperExecutable(t))
			dir := t.TempDir()
			python := filepath.Join(dir, "python")
			calls := filepath.Join(dir, "calls")
			quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
			script := "#!/bin/sh\n[ \"$1\" = -I ] || exit 10\n[ \"$2\" = -S ] || exit 10\n[ \"$3\" = -c ] || exit 10\nprintf '%s\\n' \"$4\" \"$5\" \"$6\" >> " + quote(calls) + "\nprintf '%s' '{\"generation\":\"123\"}'\n"
			if err := os.WriteFile(python, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(python)
			if err != nil {
				t.Fatal(err)
			}
			runtime := sdkRuntime{root: filepath.Dir(filepath.Dir(boundary.resolvedExecutable)), python: python, pythonInfo: info}
			raw, err := boundary.insertDeploymentPolicy(context.Background(), runtime, target, at)
			if err != nil || string(raw) != `{"generation":"123"}` {
				t.Fatal("response lost", err)
			}
			encoded, _ := target.requestJSON(at)
			expected := deploymentLockInsertProgram + "\n" + runtime.root + "\n" + string(encoded) + "\n"
			got, err := os.ReadFile(calls)
			if err != nil || string(got) != expected {
				t.Fatal("changed program or target", err)
			}
			bad := target
			bad.Bucket = "foreign-control"
			if _, err := boundary.insertDeploymentPolicy(context.Background(), runtime, bad, at); err == nil {
				t.Fatal("foreign dispatched")
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if _, err := boundary.insertDeploymentPolicy(ctx, runtime, target, at); err == nil {
				t.Fatal("canceled dispatched")
			}
			if _, err := boundary.insertDeploymentPolicy(context.Background(), runtime, target, target.Approval.ValidUntil()); err == nil {
				t.Fatal("expired dispatched")
			}
			got, _ = os.ReadFile(calls)
			if string(got) != expected {
				t.Fatal("rejected request dispatched")
			}
			script = "#!/bin/sh\nprintf x >> " + quote(calls) + "\nprintf '%s' '{\"generation\":'\nprintf SYNTHETIC_SECRET >&2\nexit 23\n"
			if err := os.WriteFile(python, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			raw, err = boundary.insertDeploymentPolicy(context.Background(), runtime, target, at)
			if err != errDeploymentPolicyInsert || string(raw) != `{"generation":` {
				t.Fatal("ambiguous evidence lost", err)
			}
			got, _ = os.ReadFile(calls)
			if string(got) != expected+"x" {
				t.Fatal("retried")
			}
		})
	}
}
func TestDeploymentPolicySubmissionBindsOriginalObjectAndApprovalWindow(t *testing.T) {
	targets, at := policyInsertFixture(t)
	for _, target := range targets {
		request, err := target.requestJSON(at)
		if err != nil {
			t.Fatal(err)
		}
		var input struct{ CRC32C string }
		if json.Unmarshal(request, &input) != nil {
			t.Fatal("fixture")
		}
		wire := map[string]any{"bucket": target.Bucket, "name": target.Object, "generation": "124", "metageneration": "1", "size": strconv.Itoa(len(target.Content)), "crc32c": input.CRC32C, "timeCreated": at.Add(time.Second).Format(time.RFC3339Nano), "contentType": "application/json"}
		raw, _ := json.Marshal(wire)
		descriptor, err := parseDeploymentPolicySubmission(raw, target, at, at.Add(2*time.Second))
		if err != nil || descriptor.Generation != 124 || !descriptor.MatchesContent(target.Content) {
			t.Fatal("valid response rejected", err)
		}
		for _, fault := range []string{"bucket", "name", "crc32c", "generation", "metageneration", "size", "timeCreated", "contentType", "approval-expired", "late", "rollback", "unknown", "duplicate", "missing"} {
			t.Run(target.Object+"/"+fault, func(t *testing.T) {
				var changed map[string]any
				if json.Unmarshal(raw, &changed) != nil {
					t.Fatal("fixture")
				}
				start, end := at, at.Add(2*time.Second)
				switch fault {
				case "approval-expired":
					end = target.Approval.ValidUntil()
				case "late":
					end = at.Add(sdkCallTimeout + time.Second)
				case "rollback":
					end = at.Add(-time.Second)
				case "unknown":
					changed["unknown"] = true
				case "duplicate":
				case "missing":
					delete(changed, "size")
				default:
					changed[fault] = "foreign"
				}
				response, _ := json.Marshal(changed)
				if fault == "duplicate" {
					response = append([]byte(`{"generation":"1",`), response[1:]...)
				}
				if _, err := parseDeploymentPolicySubmission(response, target, start, end); err == nil {
					t.Fatal("invalid response accepted")
				}
			})
		}
	}
}
