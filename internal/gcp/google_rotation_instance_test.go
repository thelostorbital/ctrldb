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

func TestGoogleRotationInstancePreservesLoginAdmission(t *testing.T) {
	withoutIdentityReuse(t)
	fastGoogleContextQuota(t)
	history, approval, now := originalRotationAccessFixture(t)
	s := history.application.source
	vm := "projects/" + s.inputs.Project + "/zones/" + s.host.Zone + "/instances/" + s.host.Instance.ID
	sa := "projects/" + s.inputs.Project + "/serviceAccounts/" + s.inputs.ServiceAccount
	var rows []backupAccessSDKFixture
	for _, p := range []struct{ permission, resource, service, kind string }{
		{"compute.instances.osAdminLogin", vm, "compute.googleapis.com", "Instance"},
		{"compute.instances.getSerialPortOutput", vm, "compute.googleapis.com", "Instance"},
		{"iam.serviceAccounts.actAs", sa, "iam.googleapis.com", "ServiceAccount"},
	} {
		target := sdkIAMContextTarget{Account: s.inputs.Account, Project: s.inputs.Project, ProjectNumber: s.number, Probe: IAMProbe{StepID: "application-rotation-login", Principal: s.inputs.Account, Permission: p.permission, Expected: IAMDecisionGranted, ResourceName: p.resource, FullResourceName: "//" + p.service + "/" + p.resource, ResourceService: p.service, ResourceType: p.service + "/" + p.kind}}
		rows = append(rows, backupAccessSDKFixture{Target: target, Response: iamContextFixture(t, target, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")})
	}
	original := growthLoginVMFixture(t, s)
	for _, fault := range []string{"none", "replacement", "schema", "account", "denied", "cancel", "expiry", "project after", "approval", "source", "review", "denied login", "denied serial", "denied actAs", "unknown", "tuple", "decision drift", "unavailable", "IAM cancel", "IAM expiry"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, _ := hostDiskReadFixture(t)
			at := now
			c.clock = func() time.Time { return at }
			c.evidenceTTL = time.Minute
			installBackupAccessSDK(t, c, sdk, rows)
			scriptResponse(t, sdk, "compute_instances_describe_"+s.host.Instance.ID, string(original), 0)
			var legacy applicationRotationLoginAdmission
			if fault == "none" {
				var err error
				legacy, err = c.readApplicationRotationLogin(context.Background(), history, approval)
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
			before := len(commandLog(t, sdk))
			instances, projects, calls := 0, 0, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "cloudresourcemanager.googleapis.com" {
					projects++
					if fault == "project after" && projects == 10 {
						raw := strings.Replace(string(project), s.number, "999999999", 1)
						return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
					}
				}
				if req.URL.Host == "policytroubleshooter.googleapis.com" {
					calls++
					target := rows[(calls-1)%3].Target
					p := target.Probe
					var input struct {
						Tuple googleContextIAMTuple `json:"accessTuple"`
					}
					if req.Method != http.MethodPost || json.NewDecoder(req.Body).Decode(&input) != nil || input.Tuple.Permission != p.Permission || input.Tuple.Resource != p.FullResourceName || input.Tuple.Context.Resource.Name != p.ResourceName || input.Tuple.Context.Resource.Service != p.ResourceService || input.Tuple.Context.Resource.Type != p.ResourceType || input.Tuple.Principal != p.Principal || instances != (calls-1)/3+1 {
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
					raw, status := googleContextProvider(t, target, overall, allow, deny, pab), http.StatusOK
					if calls == 4 {
						switch fault {
						case "tuple":
							raw = strings.ReplaceAll(raw, p.ResourceName, "projects/foreign-project")
						case "unavailable":
							raw, status = `{"error":{"message":"sensitive"}}`, http.StatusForbidden
						case "IAM cancel":
							cancel()
						case "IAM expiry":
							at = approval.ValidUntil()
						}
					}
					return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
				}
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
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
					case "replacement":
						raw = strings.Replace(raw, `"id":"`+s.host.Instance.ID+`"`, `"id":"999999999"`, 1)
					case "schema":
						raw = `{"unknown":true,` + raw[1:]
					case "account":
						raw = strings.ReplaceAll(raw, s.inputs.ServiceAccount, "foreign@example.invalid")
					case "denied":
						raw, status = `{"error":{"message":"sensitive"}}`, http.StatusForbidden
					case "cancel":
						cancel()
					case "expiry":
						at = approval.ValidUntil()
					}
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
			})
			c.googleIdentity = r
			c.reuseIdentities()
			a, h := approval, *history
			switch fault {
			case "approval":
				a = control.DeploymentApproval{}
			case "source":
				h.sourceSHA = ""
			case "review":
				h.digest = ""
			}
			got, err := c.readApplicationRotationLogin(ctx, &h, a)
			if fault == "none" {
				if err != nil || !bytes.Equal(got.JSON(), legacy.JSON()) || !got.matches(&h, a, now) || projects != 10 {
					t.Fatal("canonical admission changed", err, projects)
				}
			} else if err == nil || len(got.JSON()) != 0 {
				t.Fatal("unsafe login admission accepted", fault)
			}
			log := strings.Join(commandLog(t, sdk)[before:], "\n")
			wantPermissions, wantInstances := 3, 2
			switch fault {
			case "none", "project after", "denied actAs":
				wantPermissions = 6
			case "denied serial":
				wantPermissions = 5
			case "denied login", "unknown", "tuple", "decision drift", "unavailable", "IAM cancel", "IAM expiry":
				wantPermissions = 4
			case "approval", "source", "review":
				wantPermissions, wantInstances = 0, 0
				if projects != 0 || log != "" {
					t.Fatal("unapproved input reached provider reads")
				}
			}
			if instances != wantInstances || calls != wantPermissions || strings.Contains(log, "sdk-context") || strings.Contains(log, "compute instances describe ") || strings.Contains(log, " sign ") || strings.Contains(log, " delete ") {
				t.Fatal("fresh VM/permission boundaries, no fallback or no mutation invariant changed", instances, wantInstances)
			}
		})
	}
}
