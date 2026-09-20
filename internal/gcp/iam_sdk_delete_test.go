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

	"github.com/thelostorbital/ctrldb/internal/runner"
)

func TestSDKRoleDeleteRequiresExactConditionalTarget(t *testing.T) {
	args := iamRoleDeleteArguments(commandContext{account: "operator@example.invalid", project: "example-project"}, "ctrldbTransferRunner", "ZXhhbXBsZQ==").arguments
	got, err := parseSDKRoleDelete(args)
	if err != nil || got.RoleID != "ctrldbTransferRunner" || got.Etag != "ZXhhbXBsZQ==" {
		t.Fatal(got, err)
	}
	for _, fault := range []string{"missing", "empty", "duplicate", "foreign", "unknown", "format", "project"} {
		c := append([]string(nil), args...)
		switch fault {
		case "missing":
			c = append(c[:4], c[5:]...)
		case "empty":
			c[4] = "--etag="
		case "duplicate":
			c[9] = c[4]
		case "foreign":
			c[3] = "projects/foreign/roles/role"
		case "unknown":
			c = append(c, "--endpoint=https://example.invalid")
		case "format":
			c[5] = "--format=value(name)"
		case "project":
			c[7] = "--project=../foreign"
		}
		if _, err := parseSDKRoleDelete(c); err == nil {
			t.Fatal("unsafe target accepted", fault)
		}
	}
}

func TestIAMRollbackRoleConflictAtDispatchDoesNotRetry(t *testing.T) {
	simulator := newIAMSimulator(t)
	client := testIAMClient(t, simulator)
	desired := testDesired(t)
	record, err := client.ApplyIdentities(context.Background(), testAuthorization(), testIdentityIntent(), desired)
	if err != nil {
		t.Fatal(err)
	}
	var id string
	client.runner = iamInterceptRunner{inner: simulator, before: func(r runner.Request) {
		if len(r.Arguments) >= 4 && strings.Join(r.Arguments[:3], " ") == "iam roles delete" {
			id = r.Arguments[3]
			role := simulator.roles[id]
			role.etag++
			simulator.roles[id] = role
		}
	}}
	result, err := client.RollbackIdentities(context.Background(), testRollbackAuthorization(record), testIdentityIntent(), desired, record)
	assertIAMFailure(t, "etag changed at dispatch", err, IAMFailureProcess)
	if id == "" || simulator.roles[id].deleted || len(result.DeletedRoles) != 0 || simulator.countCalls("iam roles delete") != 1 {
		t.Fatal("conflict deleted role or retried")
	}
}

func TestIAMRollbackRoleAmbiguousResultDoesNotRetry(t *testing.T) {
	simulator := newIAMSimulator(t)
	client := testIAMClient(t, simulator)
	desired := testDesired(t)
	record, err := client.ApplyIdentities(context.Background(), testAuthorization(), testIdentityIntent(), desired)
	if err != nil {
		t.Fatal(err)
	}
	simulator.failAfterMutation = "iam roles delete"
	result, err := client.RollbackIdentities(context.Background(), testRollbackAuthorization(record), testIdentityIntent(), desired, record)
	assertIAMFailure(t, "lost deletion response", err, IAMFailureProcess)
	if simulator.countCalls("iam roles delete") != 1 || len(result.DeletedRoles) != 0 {
		t.Fatal("ambiguous outcome retried or claimed verified")
	}
}

func TestSDKRoleDeleteBridgeRejectsReplacedInterpreter(t *testing.T) {
	executable := helperExecutable(t)
	boundary := mustProcessBoundary(t, executable)
	python := filepath.Join(t.TempDir(), "python")
	script := "#!/bin/sh\n[ \"$1\" = '-I' ] || exit 9\n[ \"$2\" = '-S' ] || exit 9\n[ \"$3\" = '-c' ] || exit 9\nprintf '%s' 'fixed-role-bridge-ok'\n"
	if err := os.WriteFile(python, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(python)
	if err != nil {
		t.Fatal(err)
	}
	runtime := sdkBucketRuntime{root: filepath.Dir(filepath.Dir(boundary.resolvedExecutable)), python: python, pythonInfo: info}
	args := iamRoleDeleteArguments(commandContext{account: "operator@example.invalid", project: "example-project"}, "ctrldbTransferRunner", "ZXhhbXBsZQ==").arguments
	target, err := parseSDKRoleDelete(args)
	if err != nil {
		t.Fatal(err)
	}
	request := validProcessRequest(executable)
	request.Arguments = args
	bridge := &iamSDKBoundary{runtime: storageSDKBoundary{process: boundary, runtime: runtime}}
	result, err := bridge.Run(context.Background(), request)
	if err != nil || string(result.Stdout) != "fixed-role-bridge-ok" {
		t.Fatal("bridge failed", err)
	}
	request.Arguments = append(args[:4:4], args[5:]...)
	if _, err := bridge.Run(context.Background(), request); err == nil {
		t.Fatal("missing etag reached process")
	}
	request.Arguments = args
	if err := os.WriteFile(python+"-replacement", []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(python+"-replacement", python); err != nil {
		t.Fatal(err)
	}
	if _, err := bridge.Run(context.Background(), request); err == nil {
		t.Fatal("replaced interpreter executed")
	}
	if _, err := boundary.runSDKRoleDelete(context.Background(), request, sdkBucketRuntime{}, target); err == nil {
		t.Fatal("unprepared runtime accepted")
	}
}

type iamRoleDeletionFaultRunner struct {
	inner     runner.Runner
	fault     string
	deletedID string
}

func (f *iamRoleDeletionFaultRunner) Run(ctx context.Context, request runner.Request) (runner.Result, error) {
	result, err := f.inner.Run(ctx, request)
	if err != nil || len(request.Arguments) < 4 {
		return result, err
	}
	deleting := isSDKRoleDelete(request.Arguments)
	if deleting {
		f.deletedID = request.Arguments[3]
	}
	readback := f.deletedID != "" && strings.Join(request.Arguments[:3], " ") == "iam roles describe" && request.Arguments[3] == f.deletedID
	corrupt := deleting && f.fault != "readback" || readback && f.fault == "readback"
	if !corrupt {
		return result, nil
	}
	var document map[string]any
	if err := json.Unmarshal(result.Stdout, &document); err != nil {
		return runner.Result{}, err
	}
	switch f.fault {
	case "name":
		document["name"] = "projects/foreign-project/roles/foreignRole"
	case "permissions":
		document["includedPermissions"] = []string{"iam.roles.update"}
	case "deleted", "readback":
		document["deleted"] = false
	case "etag":
		document["etag"] = ""
	}
	result.Stdout, err = json.Marshal(document)
	return result, err
}
func TestIAMRollbackRoleRejectsUnverifiedDeletion(t *testing.T) {
	for _, fault := range []string{"name", "permissions", "deleted", "etag", "readback"} {
		t.Run(fault, func(t *testing.T) {
			simulator := newIAMSimulator(t)
			client := testIAMClient(t, simulator)
			desired := testDesired(t)
			record, err := client.ApplyIdentities(context.Background(), testAuthorization(), testIdentityIntent(), desired)
			if err != nil {
				t.Fatal(err)
			}
			client.runner = &iamRoleDeletionFaultRunner{inner: simulator, fault: fault}
			result, err := client.RollbackIdentities(context.Background(), testRollbackAuthorization(record), testIdentityIntent(), desired, record)
			assertIAMFailure(t, "unverified deletion", err, IAMFailureVerification)
			if simulator.countCalls("iam roles delete") != 1 || len(result.DeletedRoles) != 0 {
				t.Fatal("unverified deletion retried or reported as verified")
			}
		})
	}
}
