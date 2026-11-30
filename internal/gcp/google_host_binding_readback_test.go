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
)

func hostBindingReadbackProbes(t *testing.T, p *approvedPrivateNetwork, common commandContext) []IAMProbe {
	t.Helper()
	matches := hostReadQuoted.FindAllStringSubmatch(p.hostAccess.binding.Condition.Expression, -1)
	if len(matches) != 11 {
		t.Fatal("binding fixture condition")
	}
	vm, boot, data, bucket := matches[2][1], matches[4][1], matches[5][1], matches[8][1]
	p.instanceSubmission.instanceName = vm[strings.LastIndex(vm, "/")+1:]
	p.disks = map[string]deploymentDiskResult{
		"boot-disk": {submission: diskSubmission{diskName: boot[strings.LastIndex(boot, "/")+1:]}},
		"data-disk": {submission: diskSubmission{diskName: data[strings.LastIndex(data, "/")+1:]}},
	}
	p.owner.store.original.Identity.Name = strings.TrimPrefix(bucket, "projects/_/buckets/")
	principal := strings.TrimPrefix(p.hostAccess.binding.Members[0], "serviceAccount:")
	var probes []IAMProbe
	for _, row := range []struct{ name, kind, permission string }{{vm, "Instance", "compute.instances.get"}, {boot, "Disk", "compute.disks.get"}, {data, "Disk", "compute.disks.get"}, {bucket, "Bucket", "storage.buckets.get"}} {
		service := "compute.googleapis.com"
		if row.kind == "Bucket" {
			service = "storage.googleapis.com"
		}
		probes = append(probes, IAMProbe{StepID: "host-read-binding", Principal: principal, Permission: row.permission, FullResourceName: "//" + service + "/" + row.name, ResourceName: row.name, ResourceService: service, ResourceType: service + "/" + row.kind})
	}
	return probes
}

func TestGoogleHostBindingReadbackCanonicalAndRejections(t *testing.T) {
	fastGoogleContextQuota(t)
	priorRaw, err := os.ReadFile("testdata/host-binding-policy-legacy.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"none", "metrics policy", "late etag", "late binding", "late version", "late malformed", "late denied", "role drift", "response etag", "response version", "response binding", "wrong policy", "probe denied", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk := testReadClient(t, "valid", 5*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			p, request, role := hostBindingPreparationFixture(t, c)
			if json.Unmarshal(request.Body, &p.hostAccess.binding) != nil {
				t.Fatal("binding fixture")
			}
			before, wanted, err := hostReadMergedPolicy("example-project", priorRaw, request.Body)
			if err != nil {
				t.Fatal(err)
			}
			p.hostAccess.priorPolicy, p.hostAccess.wantedPolicy = before, wanted
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			condition := hostReadQuoted.FindAllStringSubmatch(p.hostAccess.binding.Condition.Expression, -1)
			common.zone = strings.Split(condition[2][1], "/")[3]
			probes := hostBindingReadbackProbes(t, p, common)
			result := wanted
			if fault == "metrics policy" {
				metricsWanted := wanted
				metricsWanted.Bindings = append(append([]iamPolicyBinding(nil), wanted.Bindings...), iamPolicyBinding{Role: "projects/example-project/roles/ctrldbHostMetrics_example", Members: append([]string(nil), p.hostAccess.binding.Members...)})
				metricsWanted = iamNormalizePolicy(metricsWanted)
				metricsPrior := wanted
				metricsPrior.Etag = "ACAB"
				p.hostMetrics = &deploymentHostAccessStage{priorPolicy: metricsPrior, wantedPolicy: metricsWanted}
				result = metricsWanted
			}
			result.Etag = "AgAC"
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
			{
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
			policy := p.hostAccess
			if fault == "metrics policy" {
				policy = p.hostMetrics
			}
			if fault == "wrong policy" {
				policy = &deploymentHostAccessStage{}
			}
			proof, err := p.verifyHostBinding(ctx, common, response, policy)
			if (err == nil) != (fault == "none" || fault == "metrics policy") {
				t.Fatal("verification decision", err)
			}
			if fault == "none" || fault == "metrics policy" {
				if want := hostBindingExpectedProof(t, response, common, probes, rows); !bytes.Equal(proof, want) {
					t.Fatal("canonical verification proof changed", string(proof))
				}
				if !bytes.Contains(proof, []byte("required-as-attached-identity-before-each-host-command")) {
					t.Fatal("object access condition lost")
				}
			} else if strings.HasPrefix(fault, "response ") || fault == "wrong policy" {
				if len(proof) != 0 {
					t.Fatal("invalid response gained evidence")
				}
			} else if !bytes.Equal(proof, good) {
				t.Fatal("original partial policy evidence lost")
			}
			want := 2
			if strings.HasPrefix(fault, "response ") || fault == "wrong policy" || fault == "role drift" || fault == "canceled" {
				want = 0
			}
			log := strings.Join(providerCommandLog(t, sdk), "\n")
			if policyCalls != want || strings.Contains(log, "projects get-iam-policy") {
				t.Fatal("policy count/fallback", policyCalls, want)
			}
			if fault != "none" && fault != "metrics policy" && fault != "probe denied" && probeCalls != 0 {
				t.Fatal("permissions before valid readback")
			}
			for _, verb := range []string{" set-iam-policy ", " create ", " delete "} {
				if strings.Contains(log, verb) {
					t.Fatal("readback mutated")
				}
			}
		})
	}
}

// hostBindingExpectedProof is the canonical verification proof: the rendered
// response policy, the decisions of the exact probe rows and the object
// access requirement.
func hostBindingExpectedProof(t *testing.T, response []byte, common commandContext, probes []IAMProbe, rows []backupAccessSDKFixture) []byte {
	t.Helper()
	result, err := iamParseProjectPolicyResponse(response)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := iamRenderPolicyDocument(result)
	if err != nil {
		t.Fatal(err)
	}
	batch := sdkIAMContextBatchTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber}
	var expected []backupAccessProbe
	var responses []string
	for i, probe := range probes {
		batch.Probes = append(batch.Probes, probe)
		expected = append(expected, backupAccessProbe{probe, backupAccessGranted})
		responses = append(responses, rows[i].Response)
	}
	decisions, err := parseIAMContextBatch([]byte("["+strings.Join(responses, ",")+"]"), batch, expected)
	if err != nil {
		t.Fatal(err)
	}
	permissions, _ := json.Marshal(decisions)
	proof, _ := json.Marshal(struct {
		Policy, Permissions json.RawMessage
		ObjectAccessCheck   string
	}{canonical, permissions, "required-as-attached-identity-before-each-host-command"})
	return proof
}
