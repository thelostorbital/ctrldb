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
	"strings"
	"testing"
)

func metricsBindingPreparationFixture(t *testing.T, c *ReadClient) (*approvedPrivateNetwork, provision.ResourceCreationRequest, string, []byte) {
	t.Helper()
	p, hostRequest, _ := hostBindingPreparationFixture(t, c)
	prior, err := os.ReadFile("testdata/host-binding-policy-legacy.json")
	if err != nil {
		t.Fatal(err)
	}
	_, granted, err := hostReadMergedPolicy("example-project", prior, hostRequest.Body)
	if err != nil {
		t.Fatal(err)
	}
	granted.Etag = "AgAC"
	p.hostAccess.response, err = iamRenderPolicyDocument(granted)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := legacyProjectPolicyJSON(p.hostAccess.response)
	if err != nil {
		t.Fatal(err)
	}
	roleRequest := p.hostAccess.roleRequest
	roleRequest.RoleID = strings.Replace(roleRequest.RoleID, "ctrldbHostRead_", "ctrldbHostMetrics_", 1)
	roleRequest.Role.Title = "CtrlDB host health metrics writer"
	roleRequest.Role.IncludedPermissions = []string{"monitoring.timeSeries.create"}
	if !validHostMetricsRole(roleRequest) {
		t.Fatal("metrics role fixture")
	}
	stage := &deploymentHostAccessStage{roleRequest: roleRequest}
	p.hostMetrics = stage
	role := iamRoleWire{Name: "projects/example-project/roles/" + roleRequest.RoleID, Title: roleRequest.Role.Title, Description: roleRequest.Role.Description, Stage: roleRequest.Role.Stage, IncludedPermissions: roleRequest.Role.IncludedPermissions, Etag: "AQAB"}
	roleRaw, _ := json.Marshal(role)
	stage.role, err = p.matchHostRole(stage, roleRaw)
	if err != nil {
		t.Fatal(err)
	}
	stage.roleJSON, _ = json.Marshal(stage.role)
	var hostBinding provision.HostReadBindingBody
	if json.Unmarshal(hostRequest.Body, &hostBinding) != nil {
		t.Fatal("host fixture")
	}
	body, _ := json.Marshal(provision.HostMetricsBindingBody{Role: role.Name, Members: hostBinding.Members})
	request := provision.ResourceCreationRequest{ResourceID: "host-metrics-binding", Body: body}
	return p, request, string(roleRaw), raw
}

func TestGoogleMetricsBindingPreparationCanonicalAndFresh(t *testing.T) {
	_, _, _, legacy := metricsBindingPreparationFixture(t, nil)
	var compact bytes.Buffer
	if json.Compact(&compact, legacy) != nil {
		t.Fatal("policy fixture")
	}
	api := compact.Bytes()
	for _, fault := range []string{"none", "etag", "binding", "version", "malformed", "denied", "canceled", "host continuity", "role drift"} {
		t.Run(fault, func(t *testing.T) {
			first := api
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
			c, _, sdk := googleSnapshotClientFixture(t, reader)
			c.reuseIdentities()
			p, request, roleBody, _ := metricsBindingPreparationFixture(t, c)
			role = roleBody
			if fault == "role drift" {
				role = strings.ReplaceAll(role, `"etag":"AQAB"`, `"etag":"ACAB"`)
			}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			target := sdkHostAccessTarget{Account: common.account, Project: common.project, Kind: "host-metrics-binding", RequestID: "11111111-2222-4333-8444-555555555555"}
			initialErr := p.prepareMetricsBinding(context.Background(), common, request, 0, &target)
			if fault == "role drift" {
				log := strings.Join(providerCommandLog(t, sdk), "\n")
				if initialErr == nil || *calls != 0 || strings.Contains(log, "projects get-iam-policy") || len(target.Body) != 0 {
					t.Fatal("changed original role admitted policy preparation")
				}
				return
			}
			if err := initialErr; err != nil {
				t.Fatal("initial preparation", err)
			}
			// The prior policy keeps the SDK printer's representation.
			if !bytes.Equal(target.PriorPolicy, legacy) || !target.valid() {
				t.Fatal("original representation or target validity")
			}
			baseline, _ := json.Marshal(target)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			if fault == "host continuity" {
				p.hostAccess.response = bytes.Replace(p.hostAccess.response, []byte(`"etag":"AgAC"`), []byte(`"etag":"ACAB"`), 1)
			}

			err := p.prepareMetricsBinding(ctx, common, request, 1, &target)
			if (err == nil) != (fault == "none") {
				t.Fatal("fresh preparation decision", err)
			}
			if fault == "none" {
				serialized, _ := json.Marshal(target)
				if !bytes.Equal(serialized, baseline) {
					t.Fatal("canonical target changed")
				}
				if len(p.hostMetrics.priorPolicy.Bindings) != 46 || len(p.hostMetrics.wantedPolicy.Bindings) != 47 || p.hostMetrics.wantedPolicy.Version != 3 {
					t.Fatal("unrelated bindings or version lost")
				}
			}
			log := strings.Join(providerCommandLog(t, sdk), "\n")
			want := 2
			if fault == "canceled" || fault == "role drift" {
				want = 1
			}
			if *calls != want || strings.Contains(log, "projects get-iam-policy") {
				t.Fatal("count or fallback", *calls, want)
			}
			for _, verb := range []string{" set-iam-policy ", " create ", " delete "} {
				if strings.Contains(log, verb) {
					t.Fatal("preparation mutated")
				}
			}
		})
	}
}
