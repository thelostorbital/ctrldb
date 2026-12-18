// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/domain"
)

func deploymentLockInsertTargetFixture(t *testing.T) sdkDeploymentLockInsertTarget {
	t.Helper()
	plan := storageFixturePlan(t)
	envelope := verifiedClaimEnvelope(t, plan)
	now := plan.Plan().CreatedAt.Add(2 * time.Minute)
	holder := control.BootstrapHolderV1{Account: storageTestAccount, WorkstationID: "ws-33333333333333333333333333333333", Hostname: "worker.example.invalid", PID: 4242, SessionID: "11111111111111111111111111111111"}
	record, err := control.NewHeldLockRecordV2(envelope, holder, "22222222222222222222222222222222", now, plan.Binding().ValidUntil, "0.1.1-dev")
	if err != nil {
		t.Fatal(err)
	}
	record.WorkflowID = domain.ProvisioningWorkflowID
	_, raw, err := control.SealLockRecordV2(record)
	if err != nil {
		t.Fatal(err)
	}
	name, err := control.LockObjectName(record.Environment)
	if err != nil {
		t.Fatal(err)
	}
	return sdkDeploymentLockInsertTarget{Account: holder.Account, Project: record.Project, Bucket: "example-control", Object: name.String(), Content: raw}
}

func TestDeploymentLockInsertRejectsForeignAndNoncanonicalRecords(t *testing.T) {
	good := deploymentLockInsertTargetFixture(t)
	if !good.valid() {
		t.Fatal("valid request rejected")
	}
	for _, fault := range []string{"account", "project", "bucket", "object", "generation", "empty", "oversize", "unknown", "duplicate", "trailing", "hash", "harness", "holder", "release-create"} {
		t.Run(fault, func(t *testing.T) {
			v := good
			switch fault {
			case "account":
				v.Account = "other@example.invalid"
			case "project":
				v.Project = "foreign-project"
			case "bucket":
				v.Bucket = "../foreign"
			case "object":
				v.Object = "locks/foreign.json"
			case "generation":
				v.ExpectedGeneration = math.MaxUint64
			case "empty":
				v.Content = nil
			case "oversize":
				v.Content = make([]byte, 32769)
			case "unknown":
				v.Content = append([]byte(`{"unexpected":true,`), good.Content[1:]...)
			case "duplicate":
				v.Content = append([]byte(`{"schema":"LockRecordV2",`), good.Content[1:]...)
			case "trailing":
				v.Content = append(append([]byte(nil), good.Content...), '\n')
			default:
				r, err := control.ParseLockRecordV2(good.Content)
				if err != nil {
					t.Fatal(err)
				}
				switch fault {
				case "hash":
					r.RecordSHA256 = strings.Repeat("f", 64)
				case "harness":
					r.WorkflowID = "WF-TEST-01"
				case "holder":
					r.Holder.Account = "other@example.invalid"
				case "release-create":
					r, err = control.ReleasedLockRecordV2(r, "0.1.1-dev")
					if err != nil {
						t.Fatal(err)
					}
				}
				if fault == "hash" {
					v.Content, _ = json.Marshal(r)
				} else {
					_, v.Content, err = control.SealLockRecordV2(r)
					if err != nil {
						t.Fatal(err)
					}
				}
			}
			if v.valid() {
				t.Fatal("unsafe request accepted", fault)
			}
		})
	}
	r, err := control.ParseLockRecordV2(good.Content)
	if err != nil {
		t.Fatal(err)
	}
	released, err := control.ReleasedLockRecordV2(r, "0.1.1-dev")
	if err != nil {
		t.Fatal(err)
	}
	good.Content, err = json.Marshal(released)
	if err != nil {
		t.Fatal(err)
	}
	good.ExpectedGeneration = 1
	if !good.valid() {
		t.Fatal("conditional release rejected")
	}
}

func TestDeploymentLockSubmissionRequiresOriginalIdentityAndExactBytes(t *testing.T) {
	target := deploymentLockInsertTargetFixture(t)
	target.ExpectedGeneration = 123
	request, err := target.requestJSON()
	if err != nil {
		t.Fatal(err)
	}
	var req struct {
		CRC32C string `json:"crc32c"`
	}
	if json.Unmarshal(request, &req) != nil {
		t.Fatal("request")
	}
	now := fixedClock()
	wire := map[string]any{"bucket": target.Bucket, "name": target.Object, "generation": "124", "metageneration": "1", "size": strconv.Itoa(len(target.Content)), "crc32c": req.CRC32C, "timeCreated": now.Format(time.RFC3339Nano), "contentType": "application/json"}
	encode := func(v map[string]any) []byte {
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	original := encode(wire)
	descriptor, err := parseDeploymentLockSubmission(original, target, now.Add(-time.Second), now.Add(time.Second))
	if err != nil || !descriptor.MatchesContent(target.Content) || descriptor.Generation != 124 {
		t.Fatal("valid response", err)
	}
	for _, fault := range []string{"bucket", "name", "generation", "metageneration", "size", "crc32c", "timeCreated", "contentType", "null", "missing", "duplicate", "unknown", "rollback", "late", "before", "after", "same-generation", "case", "number-generation", "oversize"} {
		t.Run(fault, func(t *testing.T) {
			var v map[string]any
			if json.Unmarshal(original, &v) != nil {
				t.Fatal("fixture")
			}
			start, end := now.Add(-time.Second), now.Add(time.Second)
			switch fault {
			case "null":
				v["size"] = nil
			case "missing":
				delete(v, "size")
			case "unknown":
				v["foreign"] = true
			case "rollback":
				end = start.Add(-time.Second)
			case "late":
				end = start.Add(sdkCallTimeout + time.Second)
			case "before":
				v["timeCreated"] = start.Add(-time.Nanosecond).Format(time.RFC3339Nano)
			case "after":
				v["timeCreated"] = end.Add(time.Nanosecond).Format(time.RFC3339Nano)
			case "same-generation":
				v["generation"] = "123"
			case "case":
				delete(v, "size")
				v["Size"] = strconv.Itoa(len(target.Content))
			case "number-generation":
				v["generation"] = 124
			case "duplicate", "oversize":
			default:
				v[fault] = "foreign"
			}
			raw := encode(v)
			if fault == "duplicate" {
				raw = append([]byte(`{"size":"1",`), raw[1:]...)
			}
			if fault == "oversize" {
				raw = append(raw, bytes.Repeat([]byte(" "), 16385)...)
			}
			if _, err := parseDeploymentLockSubmission(raw, target, start, end); err == nil {
				t.Fatal("invalid submission accepted", fault)
			}
		})
	}
}
