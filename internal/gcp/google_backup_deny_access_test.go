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
	"reflect"
	"strings"
	"testing"
	"time"
)

// Reconstruct the documented provider shape from independent legacy evidence.
func googleBackupDenyProvider(t *testing.T, legacy []byte) map[string]any {
	t.Helper()
	var w map[string]any
	if json.Unmarshal(legacy, &w) != nil {
		t.Fatal("fixture")
	}
	evaluation := w["evaluation"].(map[string]any)
	decision := evaluation["decision"].(map[string]any)
	tuple := decision["accessTuple"].(map[string]any)
	tuple["conditionContext"] = evaluation["conditionContext"]
	resources := []any{}
	for _, rawResource := range w["resources"].([]any) {
		resource := rawResource.(map[string]any)
		policies := []any{}
		for _, rawPolicy := range resource["policies"].([]any) {
			policy := rawPolicy.(map[string]any)
			explanations := []any{}
			for _, rawRule := range policy["rules"].([]any) {
				rule := rawRule.(map[string]any)
				explanations = append(explanations, map[string]any{
					"denyAccessState":             rule["deny"],
					"combinedDeniedPermission":    map[string]any{"permissionMatchingState": rule["permission"]},
					"combinedDeniedPrincipal":     map[string]any{"membership": rule["principal"]},
					"combinedExceptionPermission": map[string]any{"permissionMatchingState": rule["exceptionPermission"]},
					"combinedExceptionPrincipal":  map[string]any{"membership": rule["exceptionPrincipal"]},
					"condition":                   map[string]any{"expression": rule["condition"]},
					"conditionExplanation":        rule["conditionExplanation"],
				})
			}
			body := policy["policy"]
			if body == nil {
				body = map[string]any{"name": policy["name"]}
			}
			policies = append(policies, map[string]any{"policy": body, "denyAccessState": policy["deny"], "ruleExplanations": explanations})
		}
		resources = append(resources, map[string]any{"fullResourceName": resource["resource"], "denyAccessState": resource["deny"], "explainedPolicies": policies})
	}
	return map[string]any{"accessTuple": tuple, "overallAccessState": decision["overall"],
		"allowPolicyExplanation": map[string]any{"allowAccessState": decision["allow"]},
		"pabPolicyExplanation":   map[string]any{"principalAccessBoundaryAccessState": decision["boundary"]},
		"denyPolicyExplanation":  map[string]any{"denyAccessState": decision["deny"], "permissionDeniable": true, "explainedResources": resources}}
}

func equalGoogleDenyProof(a, b *backupWriterNoDeny) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	var left, right any
	if json.Unmarshal(x, &left) != nil || json.Unmarshal(y, &right) != nil {
		return false
	}
	return reflect.DeepEqual(left, right)
}

func TestGoogleBackupDenyAccessConnected(t *testing.T) {
	fastGoogleContextQuota(t)
	for _, fault := range []string{"none", "missing policy", "duplicate policy", "wrong parent", "not deniable", "missing rule", "foreign policy", "unknown ancestor", "resource limit", "policy limit", "foreign members", "dr", "direct grant", "missing own policy", "credentials changed", "rule count", "wrong tuple", "policy UID", "policy etag", "condition false", "condition missing", "rule allows", "boundary unknown", "case alias", "tuple alias", "allow alias", "deny alias", "boundary alias", "explained policy alias", "selected UID alias", "rule alias", "permission alias", "condition alias", "explanation alias", "unknown rule field", "duplicate key", "trailing", "oversize", "output limit", "403", "404", "503", "quota", "quota invalid delay", "canceled", "deadline", "identity", "wrong expectation"} {
		t.Run(fault, func(t *testing.T) {
			class := BackupHome
			if fault == "dr" {
				class = BackupDR
			}
			target, request, original, legacy, now := backupWriterFixture(t, class)
			wantDecision, wantProof, err := parseBackupWriterNoDeny(legacy, target, request, original, now, nil)
			if err != nil {
				t.Fatal(err)
			}
			data := googleBackupDenyProvider(t, legacy)
			deny := data["denyPolicyExplanation"].(map[string]any)
			resource := deny["explainedResources"].([]any)[0].(map[string]any)
			explained := resource["explainedPolicies"].([]any)[1].(map[string]any)
			policy := explained["policy"].(map[string]any)
			explanations := explained["ruleExplanations"].([]any)
			rule := explanations[1].(map[string]any)
			switch fault {
			case "missing policy":
				delete(explained, "policy")
			case "duplicate policy":
				resource["explainedPolicies"] = []any{explained, explained}
			case "wrong parent":
				resource["fullResourceName"] = "//cloudresourcemanager.googleapis.com/projects/999999999"
			case "not deniable":
				deny["permissionDeniable"] = false
			case "missing rule":
				rule["combinedDeniedPermission"] = map[string]any{}
			case "missing own policy":
				resource["explainedPolicies"] = resource["explainedPolicies"].([]any)[1:]
			case "foreign policy", "foreign members":
				state := "DENY_ACCESS_STATE_UNKNOWN_INFO"
				if fault == "foreign members" {
					state = "DENY_ACCESS_STATE_NOT_DENIED"
				}
				resource["explainedPolicies"] = append(resource["explainedPolicies"].([]any), map[string]any{"policy": map[string]any{"name": "policies/cloudresourcemanager.googleapis.com%2Fprojects%2F123456789/denypolicies/unrelated", "private": "SYNTHETIC_PRIVATE_MEMBER"}, "denyAccessState": state})
			case "unknown ancestor":
				deny["explainedResources"] = append(deny["explainedResources"].([]any), map[string]any{"fullResourceName": "//cloudresourcemanager.googleapis.com/organizations/987654321", "denyAccessState": "DENY_ACCESS_STATE_UNKNOWN_INFO"})
			case "resource limit":
				for len(deny["explainedResources"].([]any)) < 33 {
					deny["explainedResources"] = append(deny["explainedResources"].([]any), resource)
				}
			case "policy limit":
				for len(resource["explainedPolicies"].([]any)) < 501 {
					resource["explainedPolicies"] = append(resource["explainedPolicies"].([]any), explained)
				}
			case "rule count":
				explained["ruleExplanations"] = []any{}
			case "wrong tuple":
				data["accessTuple"].(map[string]any)["principal"] = "foreign@example.invalid"
			case "policy UID":
				policy["uid"] = "replacement"
			case "policy etag":
				policy["etag"] = "replacement"
			case "condition false":
				rule["conditionExplanation"].(map[string]any)["value"] = false
			case "condition missing":
				delete(rule, "conditionExplanation")
			case "rule allows":
				rule["denyAccessState"] = "DENY_ACCESS_STATE_NOT_DENIED"
			case "boundary unknown":
				data["pabPolicyExplanation"].(map[string]any)["principalAccessBoundaryAccessState"] = "PAB_ACCESS_STATE_UNKNOWN_INFO"
			case "tuple alias":
				tuple := data["accessTuple"].(map[string]any)
				tuple["Principal"] = tuple["principal"]
				delete(tuple, "principal")
			case "allow alias":
				data["allowPolicyExplanation"] = map[string]any{"AllowAccessState": "ALLOW_ACCESS_STATE_GRANTED"}
			case "deny alias":
				deny["DenyAccessState"] = deny["denyAccessState"]
				delete(deny, "denyAccessState")
			case "boundary alias":
				data["pabPolicyExplanation"] = map[string]any{"PrincipalAccessBoundaryAccessState": "PAB_ACCESS_STATE_NOT_ENFORCED"}
			case "explained policy alias":
				explained["DenyAccessState"] = explained["denyAccessState"]
				delete(explained, "denyAccessState")
			case "selected UID alias":
				policy["UID"] = policy["uid"]
				delete(policy, "uid")
			case "rule alias":
				rule["DenyAccessState"] = rule["denyAccessState"]
				delete(rule, "denyAccessState")
			case "permission alias":
				permission := rule["combinedDeniedPermission"].(map[string]any)
				permission["PermissionMatchingState"] = permission["permissionMatchingState"]
				delete(permission, "permissionMatchingState")
			case "condition alias":
				condition := rule["condition"].(map[string]any)
				condition["Expression"] = condition["expression"]
				delete(condition, "expression")
			case "explanation alias":
				explanation := rule["conditionExplanation"].(map[string]any)
				explanation["EvaluationStates"] = explanation["evaluationStates"]
				delete(explanation, "evaluationStates")
			case "unknown rule field":
				rule["unknown"] = true
			case "case alias":
				resource["FullResourceName"] = resource["fullResourceName"]
				delete(resource, "fullResourceName")
			}
			raw, _ := json.Marshal(data)
			if fault == "duplicate key" {
				raw = append([]byte(`{"overallAccessState":"UNKNOWN_INFO",`), raw[1:]...)
			}
			if fault == "trailing" {
				raw = append(raw, []byte(`{}`)...)
			}
			if fault == "oversize" {
				raw = []byte(strings.Repeat(" ", readStdoutLimit+1))
			}
			user, _ := json.Marshal(map[string]any{"email": target.Account, "verified_email": true})
			if fault == "identity" {
				user = []byte(`{"email":"foreign@example.invalid","verified_email":true}`)
			}
			r, _ := identityReaderFixture(t, string(user), strings.ReplaceAll(strings.ReplaceAll(identityProjectFixture, "123456789", target.ProjectNumber), "example-project", target.Project), 200)
			c, sdk := googleSnapshotClientFixture(t, r)
			c.clock = func() time.Time { return now }
			c.reuseIdentities()
			reader := backupAccessReader{client: c, common: commandContext{account: target.Account, project: target.Project, projectNumber: target.ProjectNumber}, request: c.identitySnapshotRequest()}
			reader.request.StdoutLimitBytes = 128 << 10
			if fault == "output limit" {
				reader.request.StdoutLimitBytes = 1
			}
			if fault == "deadline" {
				reader.request.Timeout = 20 * time.Millisecond
			}
			base := r.base
			calls := 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "policytroubleshooter.googleapis.com" {
					response, err := base.RoundTrip(req)
					if fault == "credentials changed" && req.URL.Host == "cloudresourcemanager.googleapis.com" && calls == 1 {
						if e := os.WriteFile(r.filename, []byte(`{}`), 0600); e != nil {
							t.Fatal(e)
						}
					}
					return response, err
				}
				calls++
				if req.URL.Query().Get("fields") == googleContextIAMProjection {
					overall, deny := "UNKNOWN_INFO", "DENY_ACCESS_STATE_UNKNOWN_INFO"
					if fault == "direct grant" {
						overall, deny = "CAN_ACCESS", "DENY_ACCESS_STATE_NOT_DENIED"
					}
					body := googleContextProvider(t, target.sdkIAMContextTarget, overall, "ALLOW_ACCESS_STATE_GRANTED", deny, "PAB_ACCESS_STATE_NOT_ENFORCED")
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
				}

				if calls > 3 {
					t.Fatal("unexpected retry")
				}
				var input struct {
					Tuple googleContextIAMTuple `json:"accessTuple"`
				}
				p := target.Probe
				if json.NewDecoder(req.Body).Decode(&input) != nil || input.Tuple.Principal != p.Principal || input.Tuple.Resource != p.FullResourceName || input.Tuple.Permission != p.Permission || input.Tuple.Context.Resource.Name != p.ResourceName || input.Tuple.Context.Resource.Service != p.ResourceService || input.Tuple.Context.Resource.Type != p.ResourceType || req.URL.Query().Get("fields") != googleBackupDenyAccessProjection || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != target.Project {
					t.Fatal("unbound request")
				}
				status := 200
				header := make(http.Header)
				switch fault {
				case "403":
					status = 403
				case "404":
					status = 404
				case "503":
					status = 503
				case "quota":
					if calls == 2 {
						status = 429
						header.Set("Retry-After", "0")
					}
				case "quota invalid delay":
					status = 429
					header.Set("Retry-After", "32")
				case "deadline":
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(string(raw))), Request: req}, nil
			})
			if fault == "canceled" {
				cancel()
			}
			probe := backupAccessProbe{target.Probe, backupAccessGranted}
			if fault == "wrong expectation" {
				probe.Expectation = backupAccessDenied
			}
			got, proof, err := reader.readBackupWriterDecision(ctx, probe, request, original)
			if fault == "direct grant" {
				if err != nil || proof != nil || !backupAccessMatches(got.Evaluation.Decision, backupAccessGranted) || calls != 1 {
					t.Fatal("direct grant behavior", err)
				}
			} else if fault == "none" || fault == "quota" || fault == "dr" || fault == "credentials changed" || fault == "foreign members" {
				if err != nil || got != wantDecision || proof == nil {
					t.Fatal("canonical decision changed", err, calls)
				}
				if fault != "foreign members" && !equalGoogleDenyProof(proof, wantProof) {
					t.Fatal("canonical proof changed")
				}
				encoded, _ := json.Marshal(proof)
				if strings.Contains(string(encoded), "SYNTHETIC_PRIVATE_MEMBER") {
					t.Fatal("unrelated policy members leaked")
				}
				expectedCalls := 2
				if fault == "quota" {
					expectedCalls = 3
				}
				if calls != expectedCalls {
					t.Fatal("unexpected retry", calls)
				}
			} else if err == nil || got != (backupAccessDecision{}) || proof != nil {
				t.Fatal("unsafe proof admitted", fault, err)
			}
			if (fault == "canceled" || fault == "identity" || fault == "wrong expectation") && calls != 0 {
				t.Fatal("invalid prerequisite dispatched")
			}
			if (fault == "403" || fault == "404" || fault == "503" || fault == "quota invalid delay") && calls != 2 {
				t.Fatal("retried provider failure", calls)
			}

			if strings.Contains(strings.Join(commandLog(t, sdk), "\n"), "sdk-identity") {
				t.Fatal("legacy fallback")
			}
		})
	}
}

// Fixture output was produced by the fixed legacy Python program, with the
// installed apitools encoder's recursive key ordering. Compare the actual
// bytes retained by json.RawMessage in the existing writer evidence.
func TestGoogleBackupDenyProjectionPreservesLegacyBytes(t *testing.T) {
	raw, err := os.ReadFile("testdata/backup-writer-projection.json")
	var fixture struct {
		Target   sdkBackupDenyAccessTarget `json:"target"`
		Provider json.RawMessage           `json:"provider"`
		Legacy   string                    `json:"legacyProjection"`
	}
	if err != nil || json.Unmarshal(raw, &fixture) != nil {
		t.Fatal("fixture", err)
	}
	got, err := projectGoogleBackupDenyAccess(fixture.Provider, fixture.Target)
	var want bytes.Buffer
	if json.Compact(&want, []byte(fixture.Legacy)) != nil {
		t.Fatal("legacy fixture")
	}
	if err != nil || !bytes.Equal(got, want.Bytes()) {
		t.Fatal("legacy evidence bytes changed", err)
	}
}

// The live provider reports an unevaluated tag condition as "value": null at
// both levels (attempt 109, 9 Dec 2026). The projection must keep the legacy
// absent-value bytes, or the opposite-class writer proof can never complete.
func TestGoogleBackupDenyProjectionOmitsProviderNullValues(t *testing.T) {
	raw, err := os.ReadFile("testdata/backup-writer-projection.json")
	var fixture struct {
		Target   sdkBackupDenyAccessTarget `json:"target"`
		Provider json.RawMessage           `json:"provider"`
		Legacy   string                    `json:"legacyProjection"`
	}
	if err != nil || json.Unmarshal(raw, &fixture) != nil {
		t.Fatal("fixture", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(fixture.Provider))
	decoder.UseNumber()
	var provider any
	if decoder.Decode(&provider) != nil {
		t.Fatal("provider fixture")
	}
	injected := 0
	var inject func(any)
	inject = func(value any) {
		switch v := value.(type) {
		case map[string]any:
			if explanation, ok := v["conditionExplanation"].(map[string]any); ok {
				explanation["value"] = nil
				injected++
				for _, state := range explanation["evaluationStates"].([]any) {
					state.(map[string]any)["value"] = nil
					injected++
				}
			}
			for _, member := range v {
				inject(member)
			}
		case []any:
			for _, element := range v {
				inject(element)
			}
		}
	}
	inject(provider)
	withNulls, err := json.Marshal(provider)
	if err != nil || injected < 4 || !bytes.Contains(withNulls, []byte(`"value":null`)) {
		t.Fatal("null injection", injected, err)
	}
	got, err := projectGoogleBackupDenyAccess(withNulls, fixture.Target)
	var want bytes.Buffer
	if json.Compact(&want, []byte(fixture.Legacy)) != nil {
		t.Fatal("legacy fixture")
	}
	if err != nil || !bytes.Equal(got, want.Bytes()) {
		t.Fatal("provider null values reached the writer evidence", err)
	}
}

// Explicit read-only compatibility probe. The supplied pair must be absent;
// this verifies the provider projection and never claims a positive writer proof.
func TestGoogleBackupDenyAccessInstalled(t *testing.T) {
	path := os.Getenv("CTRLDB_TEST_BACKUP_DENY_ACCESS_TARGET")
	if path == "" {
		t.Skip("explicit read-only target not configured")
	}
	raw, err := os.ReadFile(path)
	var target sdkBackupDenyAccessTarget
	if err != nil || len(raw) > 128<<10 || decodeVersionJSON(raw, &target) != nil || !target.valid() || !strings.HasSuffix(target.PolicyName, "/ctrldb-mig-absent-home-46") || !strings.HasSuffix(target.OtherPolicyName, "/ctrldb-mig-absent-dr-46") {
		t.Fatal("invalid absent-pair target")
	}
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Fatal("explicit ADC required")
	}
	r := newGoogleIdentityReader(filename)
	base := r.base
	statuses := []int{}
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		response, err := base.RoundTrip(req)
		if req.URL.Host == "policytroubleshooter.googleapis.com" && response != nil {
			statuses = append(statuses, response.StatusCode)
		}
		return response, err
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	result, readErr := r.backupDenyAccess(ctx, target)
	if len(statuses) != 1 || statuses[0] != 200 {
		t.Fatal("provider projection not verified")
	}
	if readErr != nil {
		if len(result) != 0 {
			t.Fatal("partial evidence")
		}
	} else {
		var wire backupWriterAccessWire
		if decodeVersionJSON(result, &wire) != nil {
			t.Fatal("invalid envelope")
		}
		for _, entry := range wire.Resources {
			var resource backupWriterResourceWire
			if json.Unmarshal(entry, &resource) != nil {
				t.Fatal("resource")
			}
			for _, entry := range resource.Policies {
				var policy backupWriterPolicyWire
				if json.Unmarshal(entry, &policy) != nil || policy.Name == target.PolicyName || policy.Name == target.OtherPolicyName {
					t.Fatal("unexpected selected policy")
				}
			}
		}
	}
	t.Log("official projection HTTP200; selected pair absent; no positive writer proof or cloud mutation")
}
