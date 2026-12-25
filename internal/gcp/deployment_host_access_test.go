// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const hostRoleFailureDiagnostic = `{"category":"http","httpStatus":503,"outcome":"unknown","phase":"dispatch","schema":"HostAccessMutationFailureV1"}`

func hostAccessSDKReply(t *testing.T, state *storageFactorySDKState, program string, payload []byte, persist func(), exit func(int)) (any, bool) {
	t.Helper()
	if program != hostAccessInsertProgram {
		return nil, false
	}
	var target sdkHostAccessTarget
	if json.Unmarshal(payload, &target) != nil || !target.valid() || state.Instance == nil {
		t.Fatal("host access target")
	}
	if strings.HasPrefix(target.Kind, "host-metrics-") {
		return hostMetricsSDKReply(t, state, target, persist), true
	}
	if target.Kind == "host-read-role" {
		if state.Fault == "network-instance-access-role-failed" {
			state.Events = append(state.Events, "host-read-role-failed")
			persist()
			_, _ = os.Stdout.Write([]byte(hostRoleFailureDiagnostic))
			exit(1)
		}
		if state.HostReadRole != nil {
			t.Fatal("role replay")
		}
		var request provision.HostReadRoleBody
		if json.Unmarshal(target.Body, &request) != nil {
			t.Fatal("role body")
		}
		role := map[string]any{"name": "projects/" + target.Project + "/roles/" + request.RoleID, "title": request.Role.Title, "description": request.Role.Description, "includedPermissions": request.Role.IncludedPermissions, "stage": "GA", "etag": "AQAB"}
		state.HostReadRole = role
		state.Events = append(state.Events, "host-read-role")
		readback := map[string]any{}
		for k, v := range role {
			readback[k] = v
		}
		if state.Fault == "network-instance-access-role-drift" {
			readback["includedPermissions"] = []string{"compute.instances.delete"}
		}
		raw, _ := json.Marshal(readback)
		scriptResponse(t, state.SDK, "iam_roles_describe_"+request.RoleID, string(raw), 0)
		persist()
		return role, true
	}
	if state.HostReadRole == nil || state.HostReadPolicy != nil {
		t.Fatal("binding sequence")
	}
	var policy map[string]any
	if json.Unmarshal(target.Body, &policy) != nil {
		t.Fatal("policy body")
	}
	policy["etag"] = "AgAC"
	state.HostReadPolicy = policy
	state.Events = append(state.Events, "host-read-binding")
	raw, _ := json.Marshal(policy)
	scriptResponse(t, state.SDK, "projects_get-iam-policy_"+target.Project, string(raw), 0)
	persist()
	if state.Fault == "network-instance-access-uncertain" {
		_, _ = os.Stdout.Write(raw)
		exit(23)
	}
	return projectPolicySDKResponse(policy), true
}
func verifyHostAccessFactory(t *testing.T, owner *approvedDeploymentOwnership, result *approvedDeploymentPrerequisites, state *storageFactorySDKState, path, fault string) {
	t.Helper()
	var response []byte
	var err error
	if fault == "network-instance-access" {
		type outcome struct {
			raw []byte
			err error
		}
		done := make(chan outcome, 1)
		go func() {
			raw, e := result.createHostAccess(context.Background(), testBootstrapExecutable)
			done <- outcome{raw, e}
		}()
		deadline := time.Now().Add(10 * time.Second)
		for {
			result.provider.mu.Lock()
			started := result.provider.hostAccess != nil
			result.provider.mu.Unlock()
			if started {
				break
			}
			if !time.Now().Before(deadline) {
				t.Fatal("host access did not start")
			}
			time.Sleep(time.Millisecond)
		}
		if _, e := result.createHostAccess(context.Background(), testBootstrapExecutable); e == nil {
			t.Fatal("concurrent host grant admitted")
		}
		finished := <-done
		response, err = finished.raw, finished.err
	} else {
		response, err = result.createHostAccess(context.Background(), testBootstrapExecutable)
	}
	if strings.HasPrefix(fault, "network-instance-access-install") {
		if err != nil || len(result.HostReadBinding.JSON()) == 0 {
			t.Fatal("installer host grant prerequisite", err)
		}
		verifyHostInstallerFactory(t, result, state, path)
		return
	}
	if stopErr := owner.manager.Stop(context.Background()); stopErr != nil {
		t.Fatal(stopErr)
	}
	raw, readErr := os.ReadFile(path)
	if readErr != nil || json.Unmarshal(raw, state) != nil {
		t.Fatal("host access state")
	}
	if fault == "network-instance-access-role-failed" {
		dispatches := 0
		for _, event := range state.Events {
			if event == "host-read-role-failed" {
				dispatches++
			}
		}
		if dispatches != 1 {
			t.Fatal("role failure dispatched more than once", dispatches)
		}
		if err == nil || state.HostReadRole != nil || state.HostReadPolicy != nil || string(response) != hostRoleFailureDiagnostic {
			t.Fatal("failed role diagnostic was lost or treated as success", err)
		}
		paths, e := filepath.Glob(filepath.Join(owner.storage.gate.journal.directory.Path(), "deployment-host-read-role-*.result.json"))
		if e != nil || len(paths) != 1 {
			t.Fatal("missing failed role result", e)
		}
		data, e := os.ReadFile(paths[0])
		var record struct {
			TransportSucceeded bool
			Response           []byte
		}
		if e != nil || json.Unmarshal(data, &record) != nil || record.TransportSucceeded || string(record.Response) != hostRoleFailureDiagnostic {
			t.Fatal("failed transport evidence was not preserved", e)
		}
		before := fmt.Sprint(state.Events)
		if _, e = result.createHostAccess(context.Background(), testBootstrapExecutable); e == nil {
			t.Fatal("failed role replay admitted")
		}
		data, e = os.ReadFile(path)
		if e != nil || json.Unmarshal(data, state) != nil || fmt.Sprint(state.Events) != before {
			t.Fatal("failed role replay dispatched")
		}
		return
	}
	success := fault == "network-instance-access"
	if (err == nil) != success || (len(result.HostReadBinding.JSON()) > 0) != success || state.HostReadRole == nil {
		t.Fatal("host access outcome", err, state.Events)
	}
	if (state.HostReadPolicy != nil) != (success || fault == "network-instance-access-uncertain" || fault == "network-instance-access-bucket-denied") {
		t.Fatal("unauthorized policy write", state.Events)
	}
	if fault == "network-instance-access-uncertain" && len(response) == 0 {
		t.Fatal("lost policy response")
	}
	if success {
		for _, permission := range []string{"storage.buckets.get"} {
			if !slices.Contains(state.Events, "host-control-read:"+permission) {
				t.Fatal("host bucket read permission was not verified")
			}
		}
		policyRaw, _ := json.Marshal(state.HostReadPolicy)
		policy, parseErr := iamParsePolicy(policyRaw)
		if parseErr != nil || len(policy.Bindings) != 2 {
			t.Fatal("unrelated binding lost")
		}
	}
	before := fmt.Sprint(state.Events)
	if _, err := result.createHostAccess(context.Background(), testBootstrapExecutable); err == nil {
		t.Fatal("host access replay")
	}
	raw, readErr = os.ReadFile(path)
	if readErr != nil || json.Unmarshal(raw, state) != nil || before != fmt.Sprint(state.Events) {
		t.Fatal("replay wrote")
	}
}

func TestHostRoleFailureDiagnosticPreservedWithoutReplay(t *testing.T) {
	runApprovedStorageFactory(t, nil, []string{"network-instance-access-role-failed"})
}
func TestHostReadPolicyMergePreservesUnrelatedGrants(t *testing.T) {
	plan, _, _ := plannedCostFixture(t)
	requests, err := plan.HostAccessRequests(fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	prior, err := os.ReadFile("testdata/host-read-project-policy.json")
	if err != nil {
		t.Fatal(err)
	}
	before, wanted, err := hostReadMergedPolicy("example-project", prior, requests[2].Body)
	if err != nil || len(before.Bindings) != 45 || len(wanted.Bindings) != 46 || wanted.Version != 3 || before.Version != 1 || wanted.Etag != before.Etag {
		t.Fatal("merge", err)
	}
	target := sdkHostAccessTarget{Account: "operator@example.invalid", Project: "example-project", Kind: "host-read-binding", RequestID: "11111111-2222-4333-8444-555555555555", PriorPolicy: prior, Binding: requests[2].Body}
	target.Body, _ = iamRenderPolicyDocument(wanted)
	if !target.valid() {
		t.Fatal("closed delta refused")
	}
	var b provision.HostReadBindingBody
	_ = json.Unmarshal(requests[2].Body, &b)
	for _, fault := range []string{"unconditional", "extra-member", "extra-permission", "remove-other", "stale-etag"} {
		t.Run(fault, func(t *testing.T) {
			changed := target
			binding := b
			binding.Members = append([]string(nil), b.Members...)
			switch fault {
			case "unconditional":
				binding.Condition.Expression += " || true"
			case "extra-member":
				binding.Members = append(binding.Members, "user:other@example.invalid")
			case "extra-permission":
				binding.Role = "roles/owner"
			case "remove-other":
				copy := wanted
				copy.Bindings = copy.Bindings[:1]
				changed.Body, _ = iamRenderPolicyDocument(copy)
			case "stale-etag":
				copy := wanted
				copy.Etag = "AgAC"
				changed.Body, _ = iamRenderPolicyDocument(copy)
			}
			changed.Binding, _ = json.Marshal(binding)
			if changed.valid() {
				t.Fatal("unsafe policy delta accepted")
			}
		})
	}
}

func TestHostReadConditionRestrictsControlAccessToOneLock(t *testing.T) {
	plan, _, _ := plannedCostFixture(t)
	requests, err := plan.HostAccessRequests(fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	var binding provision.HostReadBindingBody
	if json.Unmarshal(requests[2].Body, &binding) != nil {
		t.Fatal("binding")
	}
	expression := binding.Condition.Expression
	if !validHostReadCondition("example-project", expression) {
		t.Fatal("reviewed condition refused")
	}
	matches := hostReadQuoted.FindAllStringSubmatch(expression, -1)
	bucket, object, executable := matches[8][1], matches[10][1], matches[11][1]
	for name, changed := range map[string]string{
		"unconditional":            expression + " || true",
		"bucket-prefix":            strings.ReplaceAll(expression, "resource.name == '"+bucket+"'", "resource.name.startsWith('"+bucket+"')"),
		"object-prefix":            strings.ReplaceAll(expression, "resource.name in ['"+object+"'", "resource.name.startsWith('"+object+"') || resource.name in ['"+object+"'"),
		"other-object-bucket":      strings.ReplaceAll(expression, object, "projects/_/buckets/example-foreign/objects/locks/example.json"),
		"policy-object":            strings.ReplaceAll(expression, "/objects/locks/", "/objects/policy/"),
		"object-suffix":            strings.ReplaceAll(expression, object, object+"/extra"),
		"invalid-environment":      strings.ReplaceAll(expression, object, bucket+"/objects/locks/../example.json"),
		"wrong-service":            strings.ReplaceAll(expression, "'storage.googleapis.com'", "'compute.googleapis.com'"),
		"wrong-type":               strings.ReplaceAll(expression, "storage.googleapis.com/Object", "storage.googleapis.com/Bucket"),
		"project-qualified-bucket": strings.ReplaceAll(expression, "projects/_/buckets/", "projects/example-project/buckets/"),
		"executable-prefix":        strings.ReplaceAll(expression, executable, bucket+"/objects/bootstrap/"),
		"other-executable":         strings.ReplaceAll(expression, executable, bucket+"/objects/policy/example.json"),
		"foreign-executable":       strings.ReplaceAll(expression, executable, "projects/_/buckets/example-foreign/objects/bootstrap/"+strings.Repeat("a", 64)),
	} {
		t.Run(name, func(t *testing.T) {
			if changed == expression || validHostReadCondition("example-project", changed) {
				t.Fatal("broadened or malformed control read accepted")
			}
		})
	}
}

// SDK writes return full policies; gcloud readbacks use the selected fields.
func projectPolicySDKResponse(policy map[string]any) map[string]any {
	response := make(map[string]any, len(policy)+1)
	for key, value := range policy {
		response[key] = value
	}
	response["auditConfigs"] = []any{map[string]any{"service": "storage.googleapis.com", "auditLogConfigs": []any{map[string]any{"logType": "ADMIN_READ"}, map[string]any{"logType": "DATA_WRITE"}}}}
	return response
}
