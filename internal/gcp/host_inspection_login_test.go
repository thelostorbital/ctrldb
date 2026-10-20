// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

func TestHostInspectionLoginRequiresOriginalVMAndAllFreshPermissions(t *testing.T) {
	history, a, now := hostInspectionHistoryFixture(t)
	original := growthLoginVMFixture(t, history.source)
	for _, fault := range []string{"none", "identity before", "identity after", "instance error", "replacement", "service account", "metadata", "denied login", "denied serial", "denied actAs", "unknown", "principal", "resource", "duplicate", "unknown field", "permission drift", "permission error", "expiry", "clock reversal", "cancel before", "cancel during", "source changed", "review changed", "foreign approval", "evidence expiry"} {
		t.Run(fault, func(t *testing.T) {
			b := *history.source
			h := *history
			h.source = &b
			at := now
			approval := a
			if fault == "foreign approval" {
				approval = control.DeploymentApproval{}
			}
			if fault == "review changed" {
				h.review.OperationID = "op-ffffffffffffffff"
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "cancel before" {
				cancel()
			}
			identities, instances, permissions := 0, 0, 0
			got, err := observeHostInspectionLogin(ctx, &h, approval, func() time.Time { return at }, time.Minute, growthLoginReads{
				identity: func(context.Context) (string, error) {
					identities++
					if fault == "identity before" || fault == "identity after" && identities == 2 {
						return "999", nil
					}
					return b.number, nil
				},
				instance: func(context.Context) ([]byte, error) {
					instances++
					if fault == "instance error" {
						return nil, errors.New("synthetic")
					}
					raw := original
					if instances == 2 {
						switch fault {
						case "replacement":
							raw = []byte(strings.Replace(string(raw), `"id":"1001"`, `"id":"9999"`, 1))
						case "service account":
							raw = []byte(strings.Replace(string(raw), b.inputs.ServiceAccount, "foreign-sa@"+b.inputs.Project+".iam.gserviceaccount.com", 1))
						case "metadata":
							raw = []byte(strings.Replace(string(raw), "enable-oslogin", "foreign-oslogin", 1))
						}
					}
					return raw, nil
				},
				permission: func(_ context.Context, target sdkIAMContextTarget) ([]byte, error) {
					permissions++
					index := (permissions - 1) % 3
					wants := []string{"compute.instances.osAdminLogin", "compute.instances.getSerialPortOutput", "iam.serviceAccounts.actAs"}
					vm := "projects/" + b.inputs.Project + "/zones/" + b.host.Zone + "/instances/" + b.host.Instance.ID
					sa := "projects/" + b.inputs.Project + "/serviceAccounts/" + b.inputs.ServiceAccount
					resource := vm
					if index == 2 {
						resource = sa
					}
					if target.Probe.StepID != "host-inspection-login" || target.Probe.Permission != wants[index] || target.Probe.ResourceName != resource || target.Probe.Principal != b.inputs.Account || target.ProjectNumber != b.number {
						t.Fatal("unbound login permission")
					}
					raw := []byte(backupContextFixture(t, target, backupAccessWire("CAN_ACCESS", "GRANTED", "NOT_DENIED")))
					if permissions > 3 {
						switch fault {
						case "denied login", "denied serial", "denied actAs":
							if (fault == "denied login" && index == 0) || (fault == "denied serial" && index == 1) || (fault == "denied actAs" && index == 2) {
								raw = []byte(backupContextFixture(t, target, backupAccessWire("CANNOT_ACCESS", "GRANTED", "DENIED")))
							}
						case "unknown":
							raw = []byte(strings.ReplaceAll(string(raw), "DENY_ACCESS_STATE_NOT_DENIED", "DENY_ACCESS_STATE_UNKNOWN_INFO"))
						case "principal":
							raw = []byte(strings.ReplaceAll(string(raw), b.inputs.Account, "foreign@example.invalid"))
						case "resource":
							raw = []byte(strings.ReplaceAll(string(raw), resource, "projects/foreign-project"))
						case "duplicate":
							raw = append([]byte(`{"decision":{},`), raw[1:]...)
						case "unknown field":
							raw = append([]byte(`{"extra":true,`), raw[1:]...)
						case "permission drift":
							raw = []byte(strings.ReplaceAll(string(raw), "PAB_ACCESS_STATE_NOT_ENFORCED", "PAB_ACCESS_STATE_ALLOWED"))
						case "permission error":
							return nil, errors.New("synthetic")
						case "expiry":
							at = a.ValidUntil()
						case "evidence expiry":
							at = now.Add(time.Minute)
						case "clock reversal":
							at = now.Add(-time.Second)
						case "cancel during":
							cancel()
						case "source changed":
							h.review.SourceSHA256 = ""
						}
					}
					return raw, nil
				},
			})
			if fault == "foreign approval" || fault == "review changed" || fault == "cancel before" {
				if identities != 0 || instances != 0 || permissions != 0 {
					t.Fatal("unapproved input reached provider reads")
				}
			}
			if fault != "none" {
				if err == nil || len(got.JSON()) != 0 {
					t.Fatal("unsafe login admission accepted", fault)
				}
				return
			}
			if err != nil || identities != 2 || instances != 2 || permissions != 6 || !got.matches(&h, a, at) || got.validUntil.After(now.Add(time.Minute)) || got.validUntil.After(a.ValidUntil()) || got.validUntil.After(h.review.ValidUntil) {
				t.Fatal("complete login admission", err, identities, instances, permissions)
			}
			if got.matches(&h, a, got.validUntil) || got.matches(&h, a, at.Add(-time.Second)) || got.matches(&h, control.DeploymentApproval{}, at) {
				t.Fatal("receipt escaped bounds")
			}
			raw := got.JSON()
			raw[0] = '!'
			if !json.Valid(got.JSON()) {
				t.Fatal("receipt alias")
			}
		})
	}
}

func TestHostInspectionAndMaintenanceLoginBypassEarlierIdentitySnapshot(t *testing.T) {
	b, r, now := originalMaintenanceFixture(t)
	h, err := readOriginalVMMaintenanceHistory(b.source.directory, growthSourceJSON(t, r), now)
	if err != nil {
		t.Fatal(err)
	}
	a, err := control.PrepareVMMaintenanceApproval(growthSourceJSON(t, r), r.OperationID, r.Account, h.digest, r.Environment, now)
	if err != nil {
		t.Fatal(err)
	}
	f := growthReviewFixtureInputs{basis: b, now: now}
	c, _, path := growthControllerStorageSDK(t, f)
	// Keep the five-second dedup window live throughout each regression case.
	c.clock = func() time.Time { return now.Add(time.Second) }
	growthControllerCapacitySDK(t, f, path)
	proposal, err := c.ReviewOriginalHostInspectionAccess(context.Background(), OriginalHostInspectionAccessReviewOptions{Directory: b.source.directory, Account: r.Account, Project: r.Project, ApplyOperationID: r.ApplyOperationID, OperationID: "op-eeeeeeeeeeeeeeee"})
	if err != nil {
		t.Fatal(err)
	}
	inspection, err := proposal.PrepareApproval(proposal.history.review.OperationID, r.Account, backupHash(proposal.JSON()), r.Environment, c.clock().UTC())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var state storageFactorySDKState
	if json.Unmarshal(raw, &state) != nil {
		t.Fatal("state")
	}
	c.reuseIdentities()
	common := commandContext{account: r.Account, project: r.Project, zone: r.Zone}
	vmKey := "compute_instances_describe_" + b.source.host.Instance.ID + "." + backupHash([]byte("--format=json("+instanceReadbackProjection+")"))
	originalVM := growthLoginVMFixture(t, b.source)
	for _, kind := range []string{"inspection", "maintenance"} {
		for _, fault := range []string{"identity", "instance"} {
			t.Run(kind+"/"+fault, func(t *testing.T) {
				scriptResponse(t, state.SDK, "projects_describe_example-project", `{"projectId":"example-project","projectNumber":"123456789","lifecycleState":"ACTIVE"}`, 0)
				scriptResponse(t, state.SDK, vmKey, string(originalVM), 0)
				runtime, err := c.sdkRuntime(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				identity, _, err := c.readSDKIdentity(withFreshReads(context.Background()), runtime, common)
				if err != nil || identity.projectNumber != b.source.number {
					t.Fatal("identity seed", err)
				}
				if _, err := c.run(withFreshReads(context.Background()), "login cache fixture", hostDiskArguments(common, "instances", b.source.host.Instance.ID, instanceReadbackProjection)); err != nil {
					t.Fatal("instance seed", err)
				}
				if fault == "identity" {
					scriptResponse(t, state.SDK, "projects_describe_example-project", `{"projectId":"example-project","projectNumber":"987654321","lifecycleState":"ACTIVE"}`, 0)
					probe, err := c.boundary.runSDKIdentitySnapshot(context.Background(), c.identitySnapshotRequest(), runtime, sdkIdentitySnapshotTarget{Account: r.Account, Project: r.Project})
					observed, _, parseErr := parseSDKIdentitySnapshot(probe.Stdout, common)
					if err != nil || parseErr != nil || observed.projectNumber != "987654321" {
						t.Fatal("provider identity drift fixture not active", err, parseErr, observed.projectNumber)
					}
				} else {
					scriptResponse(t, state.SDK, vmKey, strings.Replace(string(originalVM), `"id":"1001"`, `"id":"9999"`, 1), 0)
				}
				if kind == "inspection" {
					_, err = c.readHostInspectionLogin(context.Background(), proposal.history, inspection)
				} else {
					_, err = c.readOriginalVMMaintenanceLogin(context.Background(), h, a)
				}
				if err == nil {
					t.Fatal("login admission reused stale provider identity or VM")
				}
			})
		}
	}
}
