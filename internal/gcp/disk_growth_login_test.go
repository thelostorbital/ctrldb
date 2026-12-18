// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

func growthLoginVMFixture(t *testing.T, s *diskGrowthSource) []byte {
	t.Helper()
	var vm map[string]any
	if json.Unmarshal(s.instance.target.Body, &vm) != nil {
		t.Fatal("body")
	}
	base := "https://www.googleapis.com/compute/v1/"
	zone := base + "projects/" + s.inputs.Project + "/zones/" + s.host.Zone
	vm["id"], vm["selfLink"], vm["zone"], vm["creationTimestamp"], vm["status"] = s.host.Instance.ID, zone+"/instances/"+s.host.Instance.Name, zone, s.host.Instance.CreatedAt.Format(time.RFC3339Nano), "RUNNING"
	vm["machineType"] = base + vm["machineType"].(string)
	for i, value := range vm["disks"].([]any) {
		d := value.(map[string]any)
		d["source"], d["index"] = base+d["source"].(string), i
	}
	nic := vm["networkInterfaces"].([]any)[0].(map[string]any)
	nic["network"], nic["subnetwork"] = base+nic["network"].(string), base+nic["subnetwork"].(string)
	delete(nic, "accessConfigs")
	return growthSourceJSON(t, vm)
}

func TestDiskGrowthLoginRequiresOriginalVMAndAllFreshPermissions(t *testing.T) {
	f := growthReviewFixture(t)
	review, err := assembleDiskGrowthReview(f.basis, f.operation, f.next, f.capacity, f.available, f.protection, f.monthly, f.now)
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := review.review.SHA256()
	a, err := control.PrepareDiskGrowthApproval(review.JSON(), f.operation, f.basis.source.inputs.Account, digest, review.review.Environment, f.now)
	if err != nil {
		t.Fatal(err)
	}
	original := growthLoginVMFixture(t, f.basis.source)
	for _, fault := range []string{"none", "identity before", "identity after", "instance error", "replacement", "service account", "metadata", "denied login", "denied serial", "denied actAs", "unknown", "principal", "resource", "duplicate", "unknown field", "permission drift", "permission error", "expiry", "clock reversal", "cancel before", "cancel during", "source changed"} {
		t.Run(fault, func(t *testing.T) {
			b := *f.basis
			at := f.now
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "cancel before" {
				cancel()
			}
			identities, instances, permissions := 0, 0, 0
			got, err := observeGrowthLogin(ctx, &b, a, func() time.Time { return at }, time.Minute, growthLoginReads{
				identity: func(context.Context) (string, error) {
					identities++
					if fault == "identity before" || fault == "identity after" && identities == 2 {
						return "999", nil
					}
					return b.source.number, nil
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
							raw = []byte(strings.Replace(string(raw), b.source.inputs.ServiceAccount, "foreign-sa@"+b.source.inputs.Project+".iam.gserviceaccount.com", 1))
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
					vm := "projects/" + b.source.inputs.Project + "/zones/" + b.source.host.Zone + "/instances/" + b.source.host.Instance.ID
					sa := "projects/" + b.source.inputs.Project + "/serviceAccounts/" + b.source.inputs.ServiceAccount
					resource := vm
					if index == 2 {
						resource = sa
					}
					if target.Probe.Permission != wants[index] || target.Probe.ResourceName != resource || target.Probe.Principal != b.source.inputs.Account || target.ProjectNumber != b.source.number {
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
							raw = []byte(strings.ReplaceAll(string(raw), b.source.inputs.Account, "foreign@example.invalid"))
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
						case "clock reversal":
							at = f.now.Add(-time.Second)
						case "cancel during":
							cancel()
						case "source changed":
							b.sourceSHA = ""
						}
					}
					return raw, nil
				},
			})
			if fault != "none" {
				if err == nil || len(got.JSON()) != 0 {
					t.Fatal("unsafe login admission accepted", fault)
				}
				return
			}
			// Login evidence lasts its lifetime, within the approval.
			expected := a.ValidUntil()
			if bound := got.observedAt.Add(time.Minute); bound.Before(expected) {
				expected = bound
			}
			if err != nil || identities != 2 || instances != 2 || permissions != 6 || !got.matches(&b, a, at) || got.validUntil != expected {
				t.Fatal("complete login admission", err, identities, instances, permissions)
			}
			if got.matches(&b, a, got.validUntil) || got.matches(&b, a, at.Add(-time.Second)) || got.matches(&b, control.DeploymentApproval{}, at) {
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
