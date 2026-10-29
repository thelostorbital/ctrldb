// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

func TestGoogleGrowthLoginPreservesSigningAdmission(t *testing.T) {
	fastGoogleContextQuota(t)
	f := growthReviewFixture(t)
	review, err := assembleDiskGrowthReview(f.basis, f.operation, f.next, f.capacity, f.available, f.protection, f.monthly, f.now)
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := review.review.SHA256()
	approval, err := control.PrepareDiskGrowthApproval(review.JSON(), f.operation, f.basis.source.inputs.Account, digest, review.review.Environment, f.now)
	if err != nil {
		t.Fatal(err)
	}
	s := f.basis.source
	vm := "projects/" + s.inputs.Project + "/zones/" + s.host.Zone + "/instances/" + s.host.Instance.ID
	sa := "projects/" + s.inputs.Project + "/serviceAccounts/" + s.inputs.ServiceAccount
	var targets []sdkIAMContextTarget
	var rows []backupAccessSDKFixture
	for _, p := range []struct{ permission, resource, service, kind string }{
		{"compute.instances.osAdminLogin", vm, "compute.googleapis.com", "Instance"},
		{"compute.instances.getSerialPortOutput", vm, "compute.googleapis.com", "Instance"},
		{"iam.serviceAccounts.actAs", sa, "iam.googleapis.com", "ServiceAccount"},
	} {
		target := sdkIAMContextTarget{Account: s.inputs.Account, Project: s.inputs.Project, ProjectNumber: s.number, Probe: IAMProbe{StepID: "disk-growth-login", Principal: s.inputs.Account, Permission: p.permission, Expected: IAMDecisionGranted, ResourceName: p.resource, FullResourceName: "//" + p.service + "/" + p.resource, ResourceService: p.service, ResourceType: p.service + "/" + p.kind}}
		targets = append(targets, target)
		rows = append(rows, backupAccessSDKFixture{Target: target, Response: iamContextFixture(t, target, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")})
	}
	original := growthLoginVMFixture(t, s)
	replaced := strings.Replace(string(original), `"id":"`+s.host.Instance.ID+`"`, `"id":"999999999"`, 1)
	for _, fault := range []string{"none", "VM replacement", "legacy VM replacement", "VM denied", "VM schema", "VM service account", "VM canceled", "project after", "denied login", "denied serial", "denied actAs", "unknown", "tuple", "decision drift", "unavailable", "expired", "canceled", "approval", "source changed"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, _ := hostDiskReadFixture(t)
			now := f.now
			c.clock = func() time.Time { return now }
			c.evidenceTTL = time.Minute
			scriptResponse(t, sdk, "compute_instances_describe_"+s.host.Instance.ID, string(original), 0)
			installBackupAccessSDK(t, c, sdk, rows)
			var legacy diskGrowthLoginAdmission
			if fault == "none" {
				legacy, err = c.readDiskGrowthLogin(context.Background(), f.basis, approval)
				if err != nil {
					t.Fatal("legacy baseline", err)
				}
			}
			user, _ := json.Marshal(map[string]any{"email": s.inputs.Account, "verified_email": true})
			project, _ := json.Marshal(map[string]any{"projectId": s.inputs.Project, "projectNumber": s.number, "lifecycleState": "ACTIVE"})
			r, _ := identityReaderFixture(t, string(user), string(project), 200)
			base := r.base
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls, projects, instances := 0, 0, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "cloudresourcemanager.googleapis.com" {
					projects++
					if fault == "project after" && projects == 10 {
						raw := strings.Replace(string(project), s.number, "999999999", 1)
						return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
					}
				}
				if req.URL.Host == "compute.googleapis.com" {
					instances++
					if req.Method != http.MethodGet || req.URL.Path != "/compute/v1/"+vm || req.URL.Query().Get("fields") != googleInstanceReadbackFields || req.Header.Get("X-Goog-User-Project") != s.inputs.Project {
						t.Fatal("unbound original VM read")
					}
					if calls != (instances-1)*3 {
						t.Fatal("VM and permission ordering changed")
					}
					raw, status := string(original), http.StatusOK
					if instances == 2 {
						switch fault {
						case "VM replacement":
							raw = replaced
						case "VM denied":
							raw, status = `{"error":{"message":"sensitive"}}`, http.StatusForbidden
						case "VM schema":
							raw = `{"unknown":true,` + raw[1:]
						case "VM service account":
							raw = strings.ReplaceAll(raw, s.inputs.ServiceAccount, "foreign@example.invalid")
						case "VM canceled":
							cancel()
						}
					}
					return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
				}
				if req.URL.Host != "policytroubleshooter.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				target := targets[(calls-1)%3]
				p := target.Probe
				var input struct {
					Tuple googleContextIAMTuple `json:"accessTuple"`
				}
				if req.Method != "POST" || json.NewDecoder(req.Body).Decode(&input) != nil || input.Tuple.Permission != p.Permission || input.Tuple.Resource != p.FullResourceName || input.Tuple.Context.Resource.Name != p.ResourceName || input.Tuple.Context.Resource.Service != p.ResourceService || input.Tuple.Context.Resource.Type != p.ResourceType || input.Tuple.Principal != p.Principal {
					t.Fatal("unbound or reordered signing permission")
				}
				overall, allow, deny, pab := "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED"
				if calls == 4 && fault == "denied login" || calls == 5 && fault == "denied serial" || calls == 6 && fault == "denied actAs" {
					overall, deny = "CANNOT_ACCESS", "DENY_ACCESS_STATE_DENIED"
				}
				if calls == 4 && fault == "unknown" {
					overall, deny = "UNKNOWN_INFO", "DENY_ACCESS_STATE_UNKNOWN_INFO"
				}
				if calls == 4 && fault == "decision drift" {
					pab = "PAB_ACCESS_STATE_NOT_ENFORCED"
				}
				raw := googleContextProvider(t, target, overall, allow, deny, pab)
				status := 200
				if calls == 4 {
					switch fault {
					case "tuple":
						raw = strings.ReplaceAll(raw, p.ResourceName, "projects/foreign-project")
					case "unavailable":
						status = 403
						raw = `{"error":{"message":"sensitive"}}`
					case "expired":
						now = approval.ValidUntil()
					case "canceled":
						cancel()
					}
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
			})
			c.googleIdentity = r
			if fault == "legacy VM replacement" {
				c.googleIdentity = nil
				scriptResponseSequence(t, sdk, "compute_instances_describe_"+s.host.Instance.ID, string(original), replaced)
			}
			c.reuseIdentities()
			a, b := approval, *f.basis
			if fault == "approval" {
				a = control.DeploymentApproval{}
			}
			if fault == "source changed" {
				b.sourceSHA = ""
			}
			before := len(commandLog(t, sdk))
			got, err := c.readDiskGrowthLogin(ctx, &b, a)
			if fault == "none" {
				if err != nil || calls != 6 || projects != 10 || instances != 2 || !bytes.Equal(got.JSON(), legacy.JSON()) || !got.matches(&b, a, f.now) {
					t.Fatal("signing admission or fresh brackets changed", err, calls, projects)
				}
			} else if err == nil || len(got.JSON()) != 0 {
				t.Fatal("unsafe signing admission accepted", fault)
			}
			want := 4
			switch fault {
			case "none", "project after", "denied actAs":
				want = 6
			case "denied serial":
				want = 5
			case "VM replacement", "VM denied", "VM schema", "VM service account", "VM canceled":
				want = 3
			case "approval", "source changed", "legacy VM replacement":
				want = 0
			}
			if calls != want {
				t.Fatal("permission pass changed", calls, want)
			}
			log := strings.Join(commandLog(t, sdk)[before:], "\n")
			if fault == "legacy VM replacement" {
				if strings.Count(log, "sdk-context") != 4 {
					t.Fatal("legacy signing admission did not stop at VM drift", log)
				}
				return
			}
			if strings.Contains(log, "compute instances describe ") || strings.Contains(log, "sdk-context") || strings.Contains(log, " sign ") || strings.Contains(log, " delete ") {
				t.Fatal("legacy fallback or mutation")
			}
			if (fault == "approval" || fault == "source changed") && (projects != 0 || log != "") {
				t.Fatal("unapproved signing read")
			}
		})
	}
}

// Exercise the actual generated client's Compute and IAM condition contexts
// without rebuilding the unrelated recovery/cost history in a race test.
func TestGoogleGrowthLoginContextAdapters(t *testing.T) {
	fastGoogleContextQuota(t)
	vm := "projects/example-project/zones/us-central1-a/instances/1001"
	sa := "projects/example-project/serviceAccounts/host@example-project.iam.gserviceaccount.com"
	for _, probe := range []struct{ permission, resource, service, kind string }{
		{"compute.instances.osAdminLogin", vm, "compute.googleapis.com", "Instance"},
		{"compute.instances.getSerialPortOutput", vm, "compute.googleapis.com", "Instance"},
		{"iam.serviceAccounts.actAs", sa, "iam.googleapis.com", "ServiceAccount"},
	} {
		target := googleContextTarget()
		target.Probe = IAMProbe{Principal: target.Account, Permission: probe.permission, ResourceName: probe.resource, FullResourceName: "//" + probe.service + "/" + probe.resource, ResourceService: probe.service, ResourceType: probe.service + "/" + probe.kind}
		provider := googleContextProvider(t, target, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")
		r, calls := googleContextFixture(t, target, provider, 200)
		raw, err := r.contextIAM(context.Background(), target)
		want := iamContextFixture(t, target, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")
		if err != nil || string(raw) != want || calls.Load() != 1 {
			t.Fatal("signing permission adapter changed", err)
		}
	}
}
