// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func TestGoogleGrowthPermissionPreservesAdmission(t *testing.T) {
	fastGoogleContextQuota(t)
	raw, err := os.ReadFile("../control/testdata/disk-growth-review.json")
	if err != nil {
		t.Fatal(err)
	}
	review, err := provision.ParseDiskGrowthReview(raw)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := review.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	approval, err := control.PrepareDiskGrowthApproval(raw, review.OperationID, review.Account, digest, review.Environment, review.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	resource := "projects/" + review.Project + "/zones/" + review.Zone + "/disks/" + review.DataDisk.ID
	target := sdkIAMContextTarget{Account: review.Account, Project: review.Project, ProjectNumber: review.ProjectNumber, Probe: IAMProbe{StepID: "disk-growth", Principal: review.Account, Permission: "compute.disks.resize", Expected: IAMDecisionGranted, ResourceName: resource, FullResourceName: "//compute.googleapis.com/" + resource, ResourceService: "compute.googleapis.com", ResourceType: "compute.googleapis.com/Disk"}}
	good := googleContextProvider(t, target, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")
	for _, fault := range []string{"none", "second denied", "second unknown", "second tuple", "second unavailable", "decision drift", "capacity changed", "legacy capacity changed", "expired", "canceled", "approval"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, _ := hostDiskReadFixture(t)
			now := review.CreatedAt
			c.clock = func() time.Time { return now }
			c.evidenceTTL = time.Minute
			googleGrowthCapacityResponses(t, sdk, review)
			installBackupAccessSDK(t, c, sdk, []backupAccessSDKFixture{{Target: target, Response: iamContextFixture(t, target, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")}})
			var legacy diskGrowthPermission
			if fault == "none" {
				legacy, err = c.readDiskGrowthPermission(context.Background(), approval)
				if err != nil {
					t.Fatal("legacy baseline", err)
				}
			}
			user, _ := json.Marshal(map[string]any{"email": review.Account, "verified_email": true})
			project, _ := json.Marshal(map[string]any{"projectId": review.Project, "projectNumber": review.ProjectNumber, "lifecycleState": "ACTIVE"})
			r, _ := identityReaderFixture(t, string(user), string(project), 200)
			base := r.base
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls, capacityCalls := 0, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "compute.googleapis.com" {
					collection, id, fields := "disks", review.BootDisk.ID, hostDiskProjection+",sizeGb,type"
					switch capacityCalls % 3 {
					case 0:
						collection, id, fields = "instances", review.Instance.ID, googleInstanceHostAttachment.fields()
					case 2:
						id = review.DataDisk.ID
					}
					capacityCalls++
					if capacityCalls > 12 || req.Method != http.MethodGet || req.URL.Path != "/compute/v1/projects/"+review.Project+"/zones/"+review.Zone+"/"+collection+"/"+id || req.URL.Query().Get("fields") != fields || len(req.URL.Query()) != 1 || req.Header.Get("X-Goog-User-Project") != review.Project {
						t.Fatal("capacity identity, projection or read order changed")
					}
					body, e := os.ReadFile(filepath.Join(sdk, "responses", "compute_"+collection+"_describe_"+id))
					if e != nil {
						t.Fatal(e)
					}
					return inheritedRoleHTTPResponse(req, string(body), http.StatusOK), nil
				}
				if req.URL.Host != "policytroubleshooter.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				var input struct {
					Tuple googleContextIAMTuple `json:"accessTuple"`
				}
				if req.Method != "POST" || json.NewDecoder(req.Body).Decode(&input) != nil || input.Tuple.Permission != "compute.disks.resize" || input.Tuple.Resource != target.Probe.FullResourceName || input.Tuple.Context.Resource.Name != resource || input.Tuple.Principal != target.Account || capacityCalls != calls*6 {
					t.Fatal("disk identity or permission changed")
				}
				raw, status := good, 200
				if calls == 2 {
					switch fault {
					case "second denied":
						raw = googleContextProvider(t, target, "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_DENIED", "PAB_ACCESS_STATE_ALLOWED")
					case "second unknown":
						raw = googleContextProvider(t, target, "UNKNOWN_INFO", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_UNKNOWN_INFO", "PAB_ACCESS_STATE_ALLOWED")
					case "second tuple":
						raw = strings.ReplaceAll(raw, resource, strings.Replace(resource, review.DataDisk.ID, review.DataDisk.Name, 1))
					case "second unavailable":
						status = 403
						raw = `{"error":{"message":"sensitive"}}`
					case "decision drift":
						raw = strings.ReplaceAll(raw, "PAB_ACCESS_STATE_ALLOWED", "PAB_ACCESS_STATE_NOT_ENFORCED")
					case "expired":
						now = approval.ValidUntil()
					case "canceled":
						cancel()
					}
				}
				if calls == 1 && fault == "capacity changed" {
					file := filepath.Join(sdk, "responses", "compute_disks_describe_"+review.DataDisk.ID)
					data, err := os.ReadFile(file)
					var wire map[string]any
					if err != nil || json.Unmarshal(data, &wire) != nil {
						t.Fatal("disk fixture")
					}
					wire["sizeGb"] = "65536"
					scriptResponse(t, sdk, "compute_disks_describe_"+review.DataDisk.ID, string(growthSourceJSON(t, wire)), 0)
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
			})
			c.googleIdentity = r
			if fault == "legacy capacity changed" {
				c.googleIdentity = nil
				file := filepath.Join(sdk, "responses", "compute_disks_describe_"+review.DataDisk.ID)
				original, e := os.ReadFile(file)
				var wire map[string]any
				if e != nil || json.Unmarshal(original, &wire) != nil {
					t.Fatal("disk fixture")
				}
				wire["sizeGb"] = "65536"
				changed := string(growthSourceJSON(t, wire))
				scriptResponseSequence(t, sdk, "compute_disks_describe_"+review.DataDisk.ID, string(original), string(original), changed)
			}
			c.reuseIdentities()
			a := approval
			if fault == "approval" {
				a = control.DeploymentApproval{}
			}
			before := len(commandLog(t, sdk))
			got, err := c.readDiskGrowthPermission(ctx, a)
			if fault == "none" {
				if err != nil || calls != 2 || !bytes.Equal(got.JSON(), legacy.JSON()) || !got.matches(approval, review.CreatedAt) {
					t.Fatal("canonical admission or freshness changed", err, calls)
				}
			} else if err == nil || len(got.JSON()) != 0 {
				t.Fatal("unsafe growth permission admitted", err)
			}
			wantCalls := 2
			if fault == "approval" || fault == "legacy capacity changed" {
				wantCalls = 0
			}
			if fault == "capacity changed" {
				wantCalls = 1
			}
			if calls != wantCalls {
				t.Fatal("fresh observation count", calls, wantCalls)
			}
			log := strings.Join(commandLog(t, sdk)[before:], "\n")
			if fault == "legacy capacity changed" {
				// This fixture logs identity snapshots and IAM with the same
				// marker: two capacity identities plus the first permission.
				if strings.Count(log, "sdk-context") != 3 {
					t.Fatal("legacy revalidation did not stop before second permission", log)
				}
				return
			}
			if strings.Contains(log, "sdk-context") || strings.Contains(log, " resize ") || strings.Contains(log, " delete ") || strings.Contains(log, "compute instances describe") || strings.Contains(log, "compute disks describe") {
				t.Fatal("legacy fallback or mutation")
			}
			if fault == "approval" && log != "" {
				t.Fatal("unapproved request caused reads")
			}
			wantCapacity := 12
			if fault == "approval" {
				wantCapacity = 0
			}
			if capacityCalls != wantCapacity {
				t.Fatal("capacity brackets changed", capacityCalls, wantCapacity)
			}
		})
	}
}

// Reuse the control layer's valid review fixture; permission admission accepts
// an approved review and does not read backup history or recompute its costs.
func googleGrowthCapacityResponses(t *testing.T, sdk string, r provision.DiskGrowthReview) {
	t.Helper()
	base := "https://www.googleapis.com/compute/v1/"
	zone := "projects/" + r.Project + "/zones/" + r.Zone
	compute := func(id provision.DiskGrowthIdentity, collection, status string) hostComputeWire {
		return hostComputeWire{id.ID, id.Name, base + zone + "/" + collection + "/" + id.Name, base + zone, id.CreatedAt.Format(time.RFC3339Nano), status}
	}
	zero, one, yes, no := 0, 1, true, false
	instance := hostInstanceWire{compute(r.Instance, "instances", "RUNNING"), []hostAttachmentWire{
		{base + zone + "/disks/" + r.BootDisk.Name, r.BootDisk.Name, &zero, &yes, &no, "SCSI", "READ_WRITE", "PERSISTENT"},
		{base + zone + "/disks/" + r.DataDisk.Name, r.DeviceName, &one, &no, &no, "SCSI", "READ_WRITE", "PERSISTENT"},
	}}
	scriptResponse(t, sdk, "compute_instances_describe_"+r.Instance.ID, string(growthSourceJSON(t, instance)), 0)
	for n, id := range []provision.DiskGrowthIdentity{r.BootDisk, r.DataDisk} {
		size, kind := r.BootSizeGiB, r.BootType
		if n == 1 {
			size, kind = r.OldSizeGiB, r.DataType
		}
		disk := hostDiskCapacityWire{hostDiskWire{compute(id, "disks", "READY"), []string{base + zone + "/instances/" + r.Instance.Name}}, strconv.FormatInt(size, 10), base + zone + "/diskTypes/" + kind}
		scriptResponse(t, sdk, "compute_disks_describe_"+id.ID, string(growthSourceJSON(t, disk)), 0)
	}
	project := map[string]string{"projectId": r.Project, "projectNumber": r.ProjectNumber, "lifecycleState": "ACTIVE"}
	scriptResponse(t, sdk, "projects_describe_"+r.Project, string(growthSourceJSON(t, project)), 0)
}
