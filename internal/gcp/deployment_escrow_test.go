// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

// escrowSDKReply emulates the single-dispatch escrow helper and the matching
// provider reads. A replayed create or grant fails the test immediately.
func escrowSDKReply(t *testing.T, state *storageFactorySDKState, program string, payload []byte, persist func(), exit func(int)) (any, bool) {
	t.Helper()
	if program != escrowInsertProgram {
		return nil, false
	}
	var target sdkEscrowTarget
	if json.Unmarshal(payload, &target) != nil || !target.valid() || state.HostReadPolicy == nil {
		t.Fatal("escrow target")
	}
	if state.EscrowSecrets == nil {
		state.EscrowSecrets, state.EscrowPolicies = map[string]map[string]any{}, map[string]map[string]any{}
	}
	var output map[string]any
	switch {
	case target.Kind == "escrow-writer":
		if state.EscrowRole != nil {
			t.Fatal("escrow role replay")
		}
		var request provision.HostReadRoleBody
		if json.Unmarshal(target.Body, &request) != nil {
			t.Fatal("escrow role body")
		}
		output = map[string]any{"name": "projects/" + target.Project + "/roles/" + request.RoleID, "title": request.Role.Title, "description": request.Role.Description, "includedPermissions": request.Role.IncludedPermissions, "stage": "GA", "etag": "AQAB"}
		state.EscrowRole = output
		raw, _ := json.Marshal(output)
		scriptResponse(t, state.SDK, "iam_roles_describe_"+request.RoleID, string(raw), 0)
	case strings.HasSuffix(target.Kind, "-binding"):
		id := strings.TrimPrefix(target.Secret, "projects/"+target.Project+"/secrets/")
		if state.EscrowSecrets[id] == nil || state.EscrowPolicies[id] != nil {
			t.Fatal("escrow grant sequence")
		}
		if err := json.Unmarshal(target.Body, &output); err != nil || output["etag"] != "ACAB" {
			t.Fatal("escrow grant etag")
		}
		// setIamPolicy answers in the standard base64 alphabet; the policy
		// readback carries the URL-safe form (live attempt 105).
		output["etag"] = "BwZiNG8/eXQ="
		state.EscrowPolicies[id] = output
		raw, _ := json.Marshal(output)
		scriptResponse(t, state.SDK, "secrets_get-iam-policy_"+id, string(raw), 0)
	default:
		var body provision.EscrowSecretBody
		if json.Unmarshal(target.Body, &body) != nil || state.EscrowRole == nil || state.EscrowSecrets[body.SecretID] != nil {
			t.Fatal("escrow secret replay or sequence")
		}
		output = map[string]any{"name": "projects/123456789/secrets/" + body.SecretID, "createTime": state.now().Format(time.RFC3339Nano), "etag": fmt.Sprintf("%q", fmt.Sprintf("%016x", len(state.EscrowSecrets)+1)), "labels": body.Secret.Labels, "replication": body.Secret.Replication}
		state.EscrowSecrets[body.SecretID] = output
		// Secret Manager reports the output-only secret state: by name in the
		// create response, by number under the readback's enum-encoding=int.
		described := maps.Clone(output)
		described["state"] = 1
		raw, _ := json.Marshal(described)
		output = maps.Clone(output)
		output["state"] = "STATE_ACTIVE"
		scriptResponse(t, state.SDK, "secrets_describe_"+body.SecretID, string(raw), 0)
		scriptResponse(t, state.SDK, "secrets_get-iam-policy_"+body.SecretID, `{"etag":"ACAB"}`, 0)
		var names []map[string]string
		for id := range state.EscrowSecrets {
			names = append(names, map[string]string{"name": "projects/123456789/secrets/" + id})
		}
		list, _ := json.Marshal(names)
		scriptResponse(t, state.SDK, "secrets_list", string(list), 0)
	}
	state.Events = append(state.Events, target.Kind)
	persist()
	if state.Fault == "network-instance-access-install-volume-escrow-uncertain" && target.Kind == "escrow-pbm" {
		raw, _ := json.Marshal(output)
		_, _ = os.Stdout.Write(raw)
		exit(23)
	}
	return output, true
}

// verifyConnectedEscrow creates escrow resources after staged runtime and
// before enrollment. An uncertain create stops without retry or later steps.
func verifyConnectedEscrow(t *testing.T, result *approvedDeploymentPrerequisites, state *storageFactorySDKState, path string) bool {
	t.Helper()
	scriptResponse(t, state.SDK, "secrets_list", "[]", 0)
	uncertain := state.Fault == "network-instance-access-install-volume-escrow-uncertain"
	_, err := result.createEscrow(context.Background())
	raw, readErr := os.ReadFile(path)
	if readErr != nil || json.Unmarshal(raw, state) != nil {
		t.Fatal("escrow provider state")
	}
	// Application access secrets continue the same chain after escrow.
	all := []string{"escrow-writer", "escrow-root", "escrow-root-binding", "escrow-pbm", "escrow-pbm-binding", "escrow-keyfile", "escrow-keyfile-binding", "escrow-cakey", "escrow-cakey-binding", "access-ca", "access-ca-binding", "access-application", "access-application-binding"}
	var events []string
	for _, event := range state.Events {
		if strings.HasPrefix(event, "escrow-") || strings.HasPrefix(event, "access-") {
			events = append(events, event)
		}
	}
	if uncertain {
		if err == nil || !slices.Equal(events, all[:4]) || len(result.Escrow.JSON()) != 0 || !result.provider.failed {
			t.Fatal("uncertain escrow continued or was accepted", err, events)
		}
		if _, err := result.createEscrow(context.Background()); err == nil {
			t.Fatal("escrow retried after uncertainty")
		}
		if _, err := enrollFixtureHost(t, result); err == nil {
			t.Fatal("enrollment admitted without verified escrow")
		}
		return false
	}
	if err != nil || !slices.Equal(events, all) || len(result.Escrow.JSON()) == 0 || result.provider.phase != "escrow-verified" {
		t.Fatal("escrow creation", err, events)
	}
	sinks := result.provider.escrow.Sinks()
	if len(sinks) != 4 || len(result.provider.escrow.AccessSinks()) != 2 {
		t.Fatal("escrow or access sinks")
	}
	for _, sink := range result.provider.escrow.AccessSinks() {
		id := strings.TrimPrefix(sink.Name, "projects/example-project/secrets/")
		policy := fmt.Sprint(state.EscrowPolicies[id])
		if state.EscrowSecrets[id]["labels"].(map[string]any)["purpose"] != "application" || !strings.Contains(policy, "roles/secretmanager.secretAccessor") || !strings.Contains(policy, "example-api@example-project.iam.gserviceaccount.com") {
			t.Fatal("access secret not scoped to its consumer", sink, policy)
		}
	}
	for i, sink := range sinks {
		id := strings.TrimPrefix(sink.Name, "projects/example-project/secrets/")
		created, _ := time.Parse(time.RFC3339Nano, fmt.Sprint(state.EscrowSecrets[id]["createTime"]))
		if sink.Key != provision.EscrowKeys[i] || !sink.CreatedAt.Equal(created) || state.EscrowPolicies[id] == nil {
			t.Fatal("escrow sink not bound to original creation", sink)
		}
	}
	before, _ := os.ReadFile(path)
	if _, err := result.createEscrow(context.Background()); err == nil {
		t.Fatal("escrow replay")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("escrow replay changed provider")
	}
	return true
}

func TestApprovedEscrowUncertainThroughSDK(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactory(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-volume-escrow-uncertain"})
}

func TestEscrowRequiresOriginalCustody(t *testing.T) {
	for _, r := range []*approvedDeploymentPrerequisites{nil, {}, {provider: &approvedPrivateNetwork{phase: "host-volume-verified"}}} {
		if raw, err := r.createEscrow(context.Background()); err == nil || len(raw) != 0 {
			t.Fatal("escrow without custody")
		}
	}
}

func TestEscrowTargetRejectsUnreviewedMutations(t *testing.T) {
	role := provision.HostReadRoleBody{RoleID: "ctrldbEscrowWriter_staging"}
	role.Role.Title, role.Role.Description, role.Role.Stage, role.Role.IncludedPermissions = "t", "d", "GA", []string{"secretmanager.versions.add"}
	roleBody, _ := json.Marshal(role)
	secret := provision.EscrowSecretBody{SecretID: "ctrldb-staging-escrow-root"}
	secret.Secret.Labels = map[string]string{"managed-by": "ctrldb", "environment": "staging", "purpose": "escrow"}
	secret.Secret.Replication.UserManaged.Replicas = []provision.EscrowReplica{{Location: "us-central1"}}
	secretBody, _ := json.Marshal(secret)
	policy, _ := iamRenderPolicyDocument(iamPolicy{Etag: "ACAB", Version: 3, Bindings: []iamPolicyBinding{{Role: "projects/example-project/roles/ctrldbEscrowWriter_staging", Members: []string{"serviceAccount:host@example-project.iam.gserviceaccount.com"}}}})
	base := sdkEscrowTarget{Account: "operator@example.invalid", Project: "example-project", RequestID: "01234567-89ab-4cde-8f01-23456789abcd"}
	valid := []sdkEscrowTarget{base, base, base}
	valid[0].Kind, valid[0].Body = "escrow-writer", roleBody
	valid[1].Kind, valid[1].Body = "escrow-root", secretBody
	valid[2].Kind, valid[2].Body, valid[2].Secret = "escrow-root-binding", policy, "projects/example-project/secrets/ctrldb-staging-escrow-root"
	for _, target := range valid {
		if !target.valid() {
			t.Fatal("reviewed escrow target rejected", target.Kind)
		}
	}
	broader := role
	broader.Role.IncludedPermissions = []string{"secretmanager.versions.add", "secretmanager.versions.access"}
	broaderBody, _ := json.Marshal(broader)
	reader, _ := iamRenderPolicyDocument(iamPolicy{Etag: "ACAB", Version: 3, Bindings: []iamPolicyBinding{{Role: "roles/secretmanager.secretAccessor", Members: []string{"serviceAccount:host@example-project.iam.gserviceaccount.com"}}}})
	unlabelled := secret
	unlabelled.Secret.Labels = map[string]string{"managed-by": "ctrldb", "environment": "staging"}
	unlabelledBody, _ := json.Marshal(unlabelled)
	cases := map[string]func(*sdkEscrowTarget){
		"broader role":        func(x *sdkEscrowTarget) { *x = valid[0]; x.Body = broaderBody },
		"reader grant":        func(x *sdkEscrowTarget) { *x = valid[2]; x.Body = reader },
		"foreign secret":      func(x *sdkEscrowTarget) { *x = valid[2]; x.Secret = "projects/other-project/secrets/x" },
		"secret labels":       func(x *sdkEscrowTarget) { *x = valid[1]; x.Body = unlabelledBody },
		"unknown kind":        func(x *sdkEscrowTarget) { *x = valid[1]; x.Kind = "escrow-other" },
		"request id":          func(x *sdkEscrowTarget) { *x = valid[1]; x.RequestID = "retry" },
		"noncanonical secret": func(x *sdkEscrowTarget) { *x = valid[1]; x.Body = append([]byte(" "), secretBody...) },
	}
	for name, mutate := range cases {
		target := base
		mutate(&target)
		if target.valid() {
			t.Fatal("unreviewed escrow target accepted:", name)
		}
	}
}

func TestEmptySecretPolicyAcceptsOnlyNoBindings(t *testing.T) {
	for _, raw := range []string{`{"etag":"ACAB"}`, `{"etag":"ACAB","version":1}`} {
		if p, err := parseEmptySecretPolicy([]byte(raw)); err != nil || p.Etag != "ACAB" || len(p.Bindings) != 0 {
			t.Fatal("empty provider policy rejected", raw)
		}
	}
	for _, raw := range []string{`{"etag":"ACAB","bindings":[{"role":"roles/owner","members":["user:a@example.invalid"]}]}`, `{"etag":"ACAB","version":3}`, `{}`, `{"etag":"ACAB","auditConfigs":[]}`, `{"etag":"ACAB"} {}`} {
		if _, err := parseEmptySecretPolicy([]byte(raw)); err == nil {
			t.Fatal("non-empty or malformed policy accepted", raw)
		}
	}
}
