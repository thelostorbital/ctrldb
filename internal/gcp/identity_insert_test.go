// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func identityTargetFixture(t *testing.T) (sdkIdentityInsertTarget, []byte) {
	t.Helper()
	b := provisionedIdentityBody{AccountID: "ctrldb-example-host"}
	b.ServiceAccount.DisplayName = "CtrlDB host-identity"
	b.ServiceAccount.Description = "ctrldb-provision/v1 review=" + strings.Repeat("a", 64)
	body, _ := json.Marshal(b)
	target := sdkIdentityInsertTarget{"operator@example.invalid", "example-project", "host-identity", "11111111-2222-4333-8444-555555555555", body}
	email := b.AccountID + "@example-project.iam.gserviceaccount.com"
	w := provisionedIdentityWire{IAMServiceAccountObservation: IAMServiceAccountObservation{Email: email, Name: "projects/example-project/serviceAccounts/" + email, ProjectID: "example-project", UniqueID: "6001", Etag: "AQAB"}, DisplayName: b.ServiceAccount.DisplayName, Description: b.ServiceAccount.Description, OAuthClientID: "6001"}
	raw, _ := json.Marshal(w)
	return target, raw
}
func TestIdentityCreateRejectsUnreviewedPayloadAndAmbiguousResponse(t *testing.T) {
	target, raw := identityTargetFixture(t)
	if _, err := parseProvisionedIdentity(raw, target); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*sdkIdentityInsertTarget){func(v *sdkIdentityInsertTarget) { v.ResourceID = "foreign" }, func(v *sdkIdentityInsertTarget) { v.RequestID = "" }, func(v *sdkIdentityInsertTarget) {
		v.Body = []byte(strings.Replace(string(v.Body), `"accountId":`, `"unknown":true,"accountId":`, 1))
	}, func(v *sdkIdentityInsertTarget) {
		v.Body = []byte(strings.Replace(string(v.Body), "CtrlDB host-identity", "Owner", 1))
	}} {
		changed := target
		mutate(&changed)
		if changed.valid() {
			t.Fatal("unreviewed payload accepted")
		}
	}
	for _, change := range [][2]string{{`"uniqueId":"6001"`, `"uniqueId":"not-numeric"`}, {`"disabled":false`, `"disabled":true`}, {`"disabled":false`, `"disabled":null`}, {`"disabled":false`, `"Disabled":false`}, {`"disabled":false`, `"disabled":false,"disabled":true`}, {"projects/example-project/serviceAccounts/", "projects/foreign-project/serviceAccounts/"}, {`"oauth2ClientId":"6001"`, `"oauth2ClientId":null`}, {`"etag":"AQAB"`, `"etag":""`}, {"CtrlDB host-identity", "foreign"}} {
		altered := strings.Replace(string(raw), change[0], change[1], 1)
		if altered == string(raw) {
			t.Fatal("unchanged fixture")
		}
		if _, err := parseProvisionedIdentity([]byte(altered), target); err == nil {
			t.Fatal("ambiguous response accepted", change[0])
		}
	}
}
func TestIdentityPermissionUsesExactProjectAndCompleteDecision(t *testing.T) {
	raw, err := os.ReadFile("testdata/identity-permissions-granted.json")
	if err != nil {
		t.Fatal(err)
	}
	target := sdkIAMContextTarget{Account: "operator@example.invalid", Project: "example-project", ProjectNumber: "123456789", Probe: IAMProbe{StepID: "host-identity", Principal: "operator@example.invalid", Permission: "iam.serviceAccounts.create", FullResourceName: "//cloudresourcemanager.googleapis.com/projects/example-project", ResourceName: "projects/example-project", ResourceService: "cloudresourcemanager.googleapis.com", ResourceType: "cloudresourcemanager.googleapis.com/Project"}}
	if !target.valid() {
		t.Fatal("invalid create tuple")
	}
	if _, err := parseBackupAccessDecision(raw, target, backupAccessGranted); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{"iam.serviceAccounts.create", "iam.serviceAccounts.get"}, {"projects/example-project", "projects/foreign-project"}, {"PAB_ACCESS_STATE_NOT_ENFORCED", "PAB_ACCESS_STATE_UNKNOWN_INFO"}, {"ALLOW_ACCESS_STATE_GRANTED", "ALLOW_ACCESS_STATE_NOT_GRANTED"}} {
		changed := strings.Replace(string(raw), pair[0], pair[1], 1)
		if changed == string(raw) {
			t.Fatal("unchanged fixture")
		}
		if _, err := parseBackupAccessDecision([]byte(changed), target, backupAccessGranted); err == nil {
			t.Fatal("unbound decision accepted")
		}
	}
}

func TestIdentityReadbackRejectsDirectGrantsAndNullPolicy(t *testing.T) {
	for _, fault := range []string{"none", "grant", "null bindings"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk := testReadClient(t, "valid", 30*time.Second)
			if err := os.MkdirAll(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			target, raw := identityTargetFixture(t)
			original, err := parseProvisionedIdentity(raw, target)
			if err != nil {
				t.Fatal(err)
			}
			scriptResponse(t, sdk, "iam_service-accounts_describe_6001", string(raw), 0)
			scriptResponse(t, sdk, "iam_service-accounts_keys_list", `[]`, 0)
			policy := `{"etag":"ACAB"}`
			if fault == "grant" {
				policy = `{"etag":"AQAB","version":1,"bindings":[{"role":"roles/iam.serviceAccountTokenCreator","members":["user:foreign@example.invalid"]}]}`
			}
			if fault == "null bindings" {
				policy = `{"etag":"ACAB","bindings":null}`
			}
			scriptResponse(t, sdk, "iam_service-accounts_get-iam-policy_6001", policy, 0)
			p := &approvedPrivateNetwork{until: fixedClock().Add(time.Minute), owner: &approvedDeploymentOwnership{store: &deploymentLockStore{read: c}, storage: approvedDeploymentStorage{gate: &approvedDeploymentStorageGate{guard: deploymentDeletionGuardRequest{ProjectNumber: "123456789"}}}}}
			proof, err := p.readIdentityIncarnation(context.Background(), target, original)
			if (err == nil) != (fault == "none") || (err == nil && len(proof) == 0) {
				t.Fatal("identity readback result", err)
			}
		})
	}
}
