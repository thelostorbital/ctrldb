// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func hostBindingPreparationFixture(t *testing.T, c *ReadClient) (*approvedPrivateNetwork, provision.ResourceCreationRequest, string) {
	t.Helper()
	plan, _, _ := plannedCostFixture(t)
	requests, err := plan.HostAccessRequests(fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	stage := &deploymentHostAccessStage{}
	if json.Unmarshal(requests[0].Body, &stage.roleRequest) != nil {
		t.Fatal("role request")
	}
	d := stage.roleRequest
	wire := iamRoleWire{Name: "projects/example-project/roles/" + d.RoleID, Title: d.Role.Title, Description: d.Role.Description, Stage: d.Role.Stage, IncludedPermissions: d.Role.IncludedPermissions, Etag: "AQAB"}
	raw, _ := json.Marshal(wire)
	p := &approvedPrivateNetwork{owner: &approvedDeploymentOwnership{store: &deploymentLockStore{read: c}}, hostAccess: stage}
	p.instanceTarget.Project = "example-project"
	stage.role, err = p.matchHostRole(stage, raw)
	if err != nil {
		t.Fatal(err)
	}
	stage.roleJSON, _ = json.Marshal(stage.role)
	return p, requests[1], string(raw)
}

func TestGoogleHostBindingPreparationCanonicalAndFresh(t *testing.T) {
	api, err := os.ReadFile("testdata/host-binding-policy-api.json")
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := os.ReadFile("testdata/host-binding-policy-legacy.json")
	if err != nil {
		t.Fatal(err)
	}
	var baseline []byte
	for _, native := range []bool{false, true} {
		for _, fault := range []string{"none", "etag", "binding", "version", "malformed", "denied", "canceled"} {
			t.Run(map[bool]string{false: "legacy", true: "google"}[native]+"/"+fault, func(t *testing.T) {
				first := legacy
				if native {
					first = api
				}
				second := append([]byte(nil), first...)
				var policy map[string]any
				if json.Unmarshal(second, &policy) != nil {
					t.Fatal("policy fixture")
				}
				switch fault {
				case "etag":
					policy["etag"] = "ACAB"
				case "binding":
					policy["bindings"] = append(policy["bindings"].([]any), map[string]any{"role": "roles/browser", "members": []string{"user:new@example.invalid"}})
				case "version":
					policy["version"] = 1
				}
				if fault == "etag" || fault == "binding" || fault == "version" {
					second, _ = json.Marshal(policy)
				}
				if fault == "malformed" {
					second = []byte(`{`)
				}
				var role string
				reader := deploymentIdentityReaderFixture(t, "operator@example.com", identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.Method != "GET" || !strings.HasPrefix(req.URL.Path, "/v1/projects/example-project/roles/") {
						t.Fatal("original role scope")
					}
					return inheritedRoleHTTPResponse(req, role, 200), nil
				}))
				codes := []int{200, 200}
				if fault == "denied" {
					codes[1] = 403
					second = []byte(`{"error":{"message":"sensitive detail"}}`)
				}
				calls := projectPolicyResponses(t, reader, projectPolicyBindings, []string{string(first), string(second)}, codes)
				var c *ReadClient
				var sdk string
				if native {
					c, _, sdk = googleSnapshotClientFixture(t, reader)
				} else {
					c, sdk = testReadClient(t, "valid", 5*time.Second)
					if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
						t.Fatal(err)
					}
				}
				c.reuseIdentities()
				p, request, roleBody := hostBindingPreparationFixture(t, c)
				role = roleBody
				scriptResponse(t, sdk, "iam_roles_describe_"+p.hostAccess.roleRequest.RoleID, role, 0)
				scriptResponseSequence(t, sdk, "projects_get-iam-policy_example-project", string(first), string(second))
				if fault == "denied" {
					scriptResponse(t, sdk, "projects_get-iam-policy_example-project.2", `denied`, 23)
				}
				common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
				target := sdkHostAccessTarget{Account: common.account, Project: common.project, Kind: "host-read-binding", RequestID: "11111111-2222-4333-8444-555555555555"}
				if err := p.prepareHostBinding(context.Background(), common, request, 0, &target); err != nil {
					t.Fatal("initial preparation", err)
				}
				if !bytes.Equal(target.PriorPolicy, legacy) || !target.valid() {
					t.Fatal("original representation or target validity")
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if fault == "canceled" {
					cancel()
				}
				err := p.prepareHostBinding(ctx, common, request, 1, &target)
				if (err == nil) != (fault == "none") {
					t.Fatal("fresh preparation decision", err)
				}
				if fault == "none" {
					serialized, _ := json.Marshal(target)
					if !native {
						baseline = serialized
					} else if !bytes.Equal(serialized, baseline) {
						t.Fatal("canonical target changed")
					}
					if len(p.hostAccess.priorPolicy.Bindings) != 45 || len(p.hostAccess.wantedPolicy.Bindings) != 46 || p.hostAccess.wantedPolicy.Version != 3 {
						t.Fatal("unrelated bindings or version lost")
					}
				}
				log := strings.Join(providerCommandLog(t, sdk), "\n")
				want := 2
				if fault == "canceled" {
					want = 1
				}
				if native {
					if *calls != want || strings.Contains(log, "projects get-iam-policy") {
						t.Fatal("count or fallback", *calls, want)
					}
				} else if strings.Count(log, "projects get-iam-policy") != want {
					t.Fatal("legacy freshness", log)
				}
				for _, verb := range []string{" set-iam-policy ", " create ", " delete "} {
					if strings.Contains(log, verb) {
						t.Fatal("preparation mutated")
					}
				}
			})
		}
	}
}

func TestLegacyProjectPolicyRepresentation(t *testing.T) {
	api, err := os.ReadFile("testdata/host-binding-policy-api.json")
	if err != nil {
		t.Fatal(err)
	}
	expected, err := os.ReadFile("testdata/host-binding-policy-legacy.json")
	if err != nil {
		t.Fatal(err)
	}
	got, err := legacyProjectPolicyJSON(api)
	if err != nil || !bytes.Equal(got, expected) {
		t.Fatal("legacy printer representation changed", err)
	}
	for _, raw := range []string{`null`, `[]`, `{`, `{"etag":"AQAB","etag":"ACAB"}`, strings.Repeat(" ", iamStdoutLimit+1) + `{}`} {
		if _, err := legacyProjectPolicyJSON([]byte(raw)); err == nil {
			t.Fatal("invalid policy representation accepted")
		}
	}
}

func TestGoogleFreshProjectBindingDocumentPreservesLimits(t *testing.T) {
	for _, fault := range []string{"large", "oversize", "forbidden", "canceled", "deadline"} {
		t.Run(fault, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			calls := 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if !strings.HasSuffix(req.URL.Path, ":getIamPolicy") {
					return base.RoundTrip(req)
				}
				calls++
				if fault == "deadline" {
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				raw := `{"etag":"AQAB","version":3,"bindings":[{"role":"roles/viewer","members":["user:other@example.invalid"],"condition":{"title":"existing","expression":"true","description":"` + strings.Repeat("a", 300<<10) + `"}}]}`
				code := 200
				if fault == "oversize" {
					raw = strings.Repeat(" ", iamStdoutLimit+1)
				}
				if fault == "forbidden" {
					code = 403
					raw = `{"error":{"message":"sensitive"}}`
				}
				return inheritedRoleHTTPResponse(req, raw, code), nil
			})
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			if fault == "deadline" {
				c.commandTimeout = 30 * time.Millisecond
			}
			raw, err := c.readFreshProjectBindingDocument(ctx, commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"})
			if fault == "large" {
				if err != nil || len(raw) <= 256<<10 {
					t.Fatal("audit limit incorrectly applied", err)
				}
			} else if err == nil || len(raw) != 0 || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("failed policy read accepted", err)
			}
			want := 1
			if fault == "canceled" {
				want = 0
			}
			if calls != want {
				t.Fatal("unexpected dispatch/retry", calls, want)
			}
		})
	}
}

func TestGoogleFreshProjectBindingDocumentInstalled(t *testing.T) {
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Skip("explicit ADC required")
	}
	common := commandContext{account: os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), project: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), projectNumber: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT_NUMBER")}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	r := newGoogleIdentityReader(filename)
	defer r.closeIdle()
	c := &ReadClient{googleIdentity: r, commandTimeout: 30 * time.Second}
	raw, err := c.readFreshProjectBindingDocument(ctx, common)
	if err != nil {
		t.Fatal("scoped preparation policy", err)
	}
	policy, err := iamParsePolicy(raw)
	if err != nil {
		t.Fatal("preparation policy schema", err)
	}
	original, err := (&IAMClient{googleIdentity: r, commandTimeout: 30 * time.Second}).readProjectPolicy(ctx, common)
	if err != nil || !reflect.DeepEqual(policy, original) {
		t.Fatal("fresh IAM policy comparison", err)
	}
	t.Log("scoped policy bindings", len(policy.Bindings), "version", policy.Version)
}
