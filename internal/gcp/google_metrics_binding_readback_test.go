// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

func TestGoogleMetricsBindingReadbackCanonicalAndRejections(t *testing.T) {
	fastGoogleContextQuota(t)
	fixture, request, originalRole, priorRaw := metricsBindingPreparationFixture(t, nil)
	before, wanted, err := hostMetricsMergedPolicy("example-project", priorRaw, request.Body)
	if err != nil {
		t.Fatal(err)
	}
	baseline := map[string][]byte{}
	for _, native := range []bool{false, true} {
		for _, fault := range []string{"none", "late etag", "late binding", "late version", "late malformed", "late denied", "role drift", "response etag", "response version", "response binding", "probe denied", "canceled"} {
			t.Run(map[bool]string{false: "legacy", true: "google"}[native]+"/"+fault, func(t *testing.T) {
				c, sdk := testReadClient(t, "valid", 5*time.Second)
				if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
					t.Fatal(err)
				}
				stage := *fixture.hostMetrics
				stage.priorPolicy, stage.wantedPolicy = before, wanted
				stage.target.Binding = bytes.Clone(request.Body)
				p := &approvedPrivateNetwork{owner: &approvedDeploymentOwnership{store: &deploymentLockStore{read: c}}, hostMetrics: &stage}
				p.instanceTarget.Project = "example-project"
				role := originalRole
				common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
				var binding provision.HostMetricsBindingBody
				if json.Unmarshal(request.Body, &binding) != nil {
					t.Fatal("binding fixture")
				}
				probes := []IAMProbe{{StepID: "host-metrics-binding", Principal: strings.TrimPrefix(binding.Members[0], "serviceAccount:"), Permission: "monitoring.timeSeries.create", FullResourceName: "//cloudresourcemanager.googleapis.com/projects/example-project", ResourceName: "projects/example-project", ResourceService: "cloudresourcemanager.googleapis.com", ResourceType: "cloudresourcemanager.googleapis.com/Project"}}
				result := wanted
				result.Etag = "AQAD"
				good, _ := iamRenderPolicyDocument(result)
				response := append([]byte(nil), good...)
				switch fault {
				case "response etag":
					result.Etag = before.Etag
					response, _ = iamRenderPolicyDocument(result)
				case "response version":
					response = bytes.Replace(good, []byte(`"version":3`), []byte(`"version":1`), 1)
				case "response binding":
					result.Bindings = result.Bindings[:len(result.Bindings)-1]
					response, _ = iamRenderPolicyDocument(result)
				}
				second := append([]byte(nil), good...)
				var wire map[string]any
				if json.Unmarshal(second, &wire) != nil {
					t.Fatal("policy fixture")
				}
				switch fault {
				case "late etag":
					wire["etag"] = "ACAB"
				case "late binding":
					wire["bindings"] = wire["bindings"].([]any)[:len(wire["bindings"].([]any))-1]
				case "late version":
					wire["version"] = 1
				}
				if fault == "late etag" || fault == "late binding" || fault == "late version" {
					second, _ = json.Marshal(wire)
				}
				if fault == "late malformed" {
					second = []byte(`{`)
				}
				if fault == "role drift" {
					role = strings.ReplaceAll(role, `"etag":"AQAB"`, `"etag":"ACAB"`)
				}
				scriptResponse(t, sdk, "iam_roles_describe_"+p.hostMetrics.roleRequest.RoleID, role, 0)
				scriptResponseSequence(t, sdk, "projects_get-iam-policy_example-project", string(good), string(second))
				if fault == "late denied" {
					scriptResponse(t, sdk, "projects_get-iam-policy_example-project.2", `denied`, 23)
				}
				rows := make([]backupAccessSDKFixture, len(probes))
				for i, probe := range probes {
					target := sdkIAMContextTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber, Probe: probe}
					overall, allow := "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED"
					if fault == "probe denied" && i == 0 {
						overall, allow = "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED"
					}
					rows[i] = backupAccessSDKFixture{Target: target, Response: iamContextFixture(t, target, overall, allow, "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")}
				}
				installBackupAccessSDK(t, c, sdk, rows)
				policyCalls, probeCalls := 0, 0
				if native {
					reader := deploymentIdentityReaderFixture(t, common.account, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
						if req.Method != "GET" || !strings.HasPrefix(req.URL.Path, "/v1/projects/example-project/roles/") {
							t.Fatal("role capability")
						}
						return inheritedRoleHTTPResponse(req, role, 200), nil
					}))
					base := reader.base
					reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
						if strings.HasSuffix(req.URL.Path, ":getIamPolicy") {
							policyCalls++
							if req.Method != "POST" || req.URL.Path != "/v1/projects/example-project:getIamPolicy" || req.URL.Query().Get("fields") != "bindings,etag,version" {
								t.Fatal("policy scope")
							}
							raw, code := good, 200
							if policyCalls > 1 {
								raw = second
								if fault == "late denied" {
									code = 403
									raw = []byte(`{"error":{"message":"sensitive"}}`)
								}
							}
							return inheritedRoleHTTPResponse(req, string(raw), code), nil
						}
						if req.URL.Host == "policytroubleshooter.googleapis.com" {
							probeCalls++
							var input struct {
								Tuple googleContextIAMTuple `json:"accessTuple"`
							}
							if json.NewDecoder(req.Body).Decode(&input) != nil {
								t.Fatal("probe request")
							}
							for i, probe := range probes {
								if input.Tuple.Principal == probe.Principal && input.Tuple.Resource == probe.FullResourceName && input.Tuple.Permission == probe.Permission && input.Tuple.Context.Resource.Name == probe.ResourceName && input.Tuple.Context.Resource.Type == probe.ResourceType && input.Tuple.Context.Resource.Service == probe.ResourceService {
									overall, allow := "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED"
									if fault == "probe denied" && i == 0 {
										overall, allow = "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED"
									}
									return inheritedRoleHTTPResponse(req, googleContextProvider(t, rows[i].Target, overall, allow, "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED"), 200), nil
								}
							}
							t.Fatal("unexpected permission scope")
						}
						return base.RoundTrip(req)
					})
					c.googleIdentity = reader
				}
				c.reuseIdentities()
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if fault == "canceled" {
					cancel()
				}
				proof, err := p.verifyMetricsBinding(ctx, common, response)
				if (err == nil) != (fault == "none") {
					t.Fatal("verification decision", err)
				}
				if fault == "none" {
					if !native {
						baseline[fault] = append([]byte(nil), proof...)
					} else if !bytes.Equal(proof, baseline[fault]) {
						t.Fatal("canonical verification proof changed")
					}
					if native && probeCalls != 1 {
						t.Fatal("existing permission reuse changed", probeCalls)
					}

				} else if strings.HasPrefix(fault, "response ") {
					if len(proof) != 0 {
						t.Fatal("invalid response gained evidence")
					}
				} else if !bytes.Equal(proof, good) {
					t.Fatal("original partial policy evidence lost")
				}
				want := 2
				if strings.HasPrefix(fault, "response ") || fault == "role drift" || fault == "canceled" {
					want = 0
				}
				log := strings.Join(providerCommandLog(t, sdk), "\n")
				if native {
					if policyCalls != want || strings.Contains(log, "projects get-iam-policy") {
						t.Fatal("policy count/fallback", policyCalls, want)
					}
					if fault != "none" && fault != "probe denied" && probeCalls != 0 {
						t.Fatal("permissions before valid readback")
					}
				} else if strings.Count(log, "projects get-iam-policy") != want {
					t.Fatal("legacy readback freshness", log)
				}
				for _, verb := range []string{" set-iam-policy ", " create ", " delete "} {
					if strings.Contains(log, verb) {
						t.Fatal("readback mutated")
					}
				}
			})
		}
	}
}
