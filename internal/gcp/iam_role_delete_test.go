// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

func TestIAMRollbackRoleConflictAtDispatchDoesNotRetry(t *testing.T) {
	simulator := newIAMSimulator(t)
	client := testIAMClient(t, simulator)
	desired := testDesired(t)
	record, err := client.ApplyIdentities(context.Background(), testAuthorization(), testIdentityIntent(), desired)
	if err != nil {
		t.Fatal(err)
	}
	var id string
	setIAMRunner(t, client, iamInterceptRunner{inner: simulator, before: func(r runner.Request) {
		if len(r.Arguments) >= 4 && strings.Join(r.Arguments[:3], " ") == "iam roles delete" {
			id = r.Arguments[3]
			role := simulator.roles[id]
			role.etag++
			simulator.roles[id] = role
		}
	}})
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
	deleting := strings.Join(request.Arguments[:3], " ") == "iam roles delete"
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
			setIAMRunner(t, client, &iamRoleDeletionFaultRunner{inner: simulator, fault: fault})
			result, err := client.RollbackIdentities(context.Background(), testRollbackAuthorization(record), testIdentityIntent(), desired, record)
			assertIAMFailure(t, "unverified deletion", err, IAMFailureVerification)
			if simulator.countCalls("iam roles delete") != 1 || len(result.DeletedRoles) != 0 {
				t.Fatal("unverified deletion retried or reported as verified")
			}
		})
	}
}
