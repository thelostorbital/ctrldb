// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

func identitySDKReply(t *testing.T, state *storageFactorySDKState, program string, payload []byte, persist func(), exit func(int)) (any, bool) {
	t.Helper()
	if program != identityInsertProgram {
		return firewallSDKReply(t, state, program, payload, persist, exit)
	}
	var target sdkIdentityInsertTarget
	var body provisionedIdentityBody
	if json.Unmarshal(payload, &target) != nil || !target.valid() || json.Unmarshal(target.Body, &body) != nil || state.Address == nil {
		t.Fatal("identity creation scope")
	}
	if state.Identities == nil {
		state.Identities = map[string]provisionedIdentityWire{}
	}
	email := body.AccountID + "@" + target.Project + ".iam.gserviceaccount.com"
	for _, existing := range state.Identities {
		if existing.Email == email {
			t.Fatal("identity replay")
		}
	}
	key, uid := target.ResourceID, "6001"
	if target.ResourceID == "transfer-identity" {
		uid = "6002"
		if state.Identities["host-identity"].UniqueID != "6001" {
			t.Fatal("missing original host")
		}
	}
	// A restore rehearsal's isolated target has its own host identity beside
	// the original deployment's.
	if _, ok := state.Identities[key]; ok && target.ResourceID == "host-identity" {
		key, uid = "restore-host-identity", "6003"
	}
	if _, ok := state.Identities[key]; ok {
		t.Fatal("identity replay")
	}
	original := provisionedIdentityWire{IAMServiceAccountObservation: IAMServiceAccountObservation{Email: email, Name: "projects/" + target.Project + "/serviceAccounts/" + email, ProjectID: target.Project, UniqueID: uid, Etag: "AQAB"}, DisplayName: body.ServiceAccount.DisplayName, Description: body.ServiceAccount.Description, OAuthClientID: uid}
	state.Identities[key] = original
	observed := original
	if state.Fault == "network-identity-replaced" {
		observed.UniqueID = "6999"
	}
	raw, _ := json.Marshal(observed)
	scriptResponse(t, state.SDK, "iam_service-accounts_describe_"+uid, string(raw), 0)
	scriptResponse(t, state.SDK, "iam_service-accounts_get-iam-policy_"+uid, `{"etag":"ACAB"}`, 0)
	keys := `[]`
	if state.Fault == "network-identity-keys" {
		keys = `[{"name":"projects/example-project/serviceAccounts/6001/keys/foreign","keyType":"USER_MANAGED"}]`
	}
	scriptResponse(t, state.SDK, "iam_service-accounts_keys_list", keys, 0)
	rows := []iamServiceAccountListWire{{Email: "123456789-compute@developer.gserviceaccount.com", ProjectID: target.Project, UniqueID: "123456789"}}
	for _, r := range state.Identities {
		rows = append(rows, iamServiceAccountListWire{r.Email, r.ProjectID, r.UniqueID})
	}
	raw, _ = json.Marshal(rows)
	scriptResponse(t, state.SDK, "iam_service-accounts_list", string(raw), 0)
	state.Events = append(state.Events, "identity:"+uid)
	persist()
	if state.Fault == "network-identity-uncertain" {
		raw, _ = json.Marshal(original)
		_, _ = os.Stdout.Write(raw)
		exit(23)
	}
	return original, true
}
func verifyIdentityFactory(t *testing.T, owner *approvedDeploymentOwnership, state *storageFactorySDKState, path, fault string) {
	t.Helper()
	result, response, err := owner.createPrerequisites(context.Background(), true, true)
	if stopErr := owner.manager.Stop(context.Background()); stopErr != nil {
		t.Fatal(stopErr)
	}
	raw, readErr := os.ReadFile(path)
	if readErr != nil || json.Unmarshal(raw, state) != nil {
		t.Fatal("state")
	}
	if (err == nil) != (fault == "network-identities") {
		t.Fatal("identity outcome", err, state.Events)
	}
	if state.Address == nil {
		t.Fatal("identity fault not reached", err, state.Events)
	}
	expected := 1
	if fault == "network-identity-denied" {
		expected = 0
	}
	if fault == "network-identities" {
		expected = 2
	}
	if len(state.Identities) != expected {
		t.Fatal("unexpected identity writes", err, state.Events)
	}
	if fault == "network-identities" {
		if len(result.Host.JSON()) == 0 || len(result.Transfer.JSON()) == 0 {
			t.Fatal("pair evidence missing")
		}
	} else if len(result.Host.JSON()) != 0 || len(result.Transfer.JSON()) != 0 {
		t.Fatal("failed creation gained evidence")
	}
	if fault == "network-identity-uncertain" && len(response) == 0 {
		t.Fatal("original uncertain response lost")
	}
	before := fmt.Sprint(state.Events)
	if _, _, again := owner.createPrerequisites(context.Background(), true, true); again == nil {
		t.Fatal("replayed infrastructure")
	}
	raw, readErr = os.ReadFile(path)
	if readErr != nil || json.Unmarshal(raw, state) != nil || before != fmt.Sprint(state.Events) {
		t.Fatal("retry mutated provider")
	}
}
