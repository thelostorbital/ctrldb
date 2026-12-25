// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func googleHostRoleFixture(t *testing.T, client *ReadClient) (*approvedPrivateNetwork, *deploymentHostAccessStage, string) {
	t.Helper()
	stage := &deploymentHostAccessStage{}
	stage.roleRequest.RoleID = "ctrldbHostRead_example"
	role := &stage.roleRequest.Role
	role.Title, role.Description, role.Stage = "Host reader", "Fictional host resource reader", "GA"
	role.IncludedPermissions = []string{"compute.disks.get", "compute.instances.get", "storage.buckets.get", "storage.objects.get"}
	raw, err := json.Marshal(iamRoleWire{Name: "projects/example-project/roles/" + stage.roleRequest.RoleID, Title: role.Title, Description: role.Description, Stage: role.Stage, IncludedPermissions: role.IncludedPermissions, Etag: "original-etag"})
	if err != nil {
		t.Fatal(err)
	}
	provider := &approvedPrivateNetwork{owner: &approvedDeploymentOwnership{store: &deploymentLockStore{read: client}}, hostAccess: stage}
	provider.instanceTarget.Project = "example-project"
	stage.role, err = provider.matchHostRole(stage, raw)
	if err != nil {
		t.Fatal(err)
	}
	stage.roleJSON, _ = json.Marshal(stage.role)
	return provider, stage, string(raw)
}

func TestGoogleOriginalHostRoleEvidenceAndRejections(t *testing.T) {
	for _, fault := range []string{"none", "etag", "permission", "project", "instance project", "deleted", "disabled", "missing original", "changed original", "denied", "absent", "quota", "canceled", "deadline", "identity", "number"} {
		t.Run(fault, func(t *testing.T) {
			var raw string
			calls := 0
			client := inheritedRoleClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				if calls != 1 || req.Method != "GET" || req.URL.Path != "/v1/projects/example-project/roles/ctrldbHostRead_example" {
					t.Fatal("wrong role capability or retry")
				}
				status := 200
				switch fault {
				case "denied":
					status = 403
				case "absent":
					status = 404
				case "quota":
					status = 429
				case "deadline":
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				return inheritedRoleHTTPResponse(req, raw, status), nil
			}))
			provider, stage, body := googleHostRoleFixture(t, client)
			raw = body
			want := bytes.Clone(stage.roleJSON)
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "etag":
				raw = strings.ReplaceAll(raw, "original-etag", "changed-etag")
			case "permission":
				raw = strings.ReplaceAll(raw, "compute.instances.get", "compute.instances.delete")
			case "project":
				raw = strings.ReplaceAll(raw, "projects/example-project", "projects/foreign-project")
			case "instance project":
				provider.instanceTarget.Project = "foreign-project"
			case "deleted":
				raw = strings.ReplaceAll(raw, `"deleted":false`, `"deleted":true`)
			case "disabled":
				raw = strings.ReplaceAll(raw, `"GA"`, `"DISABLED"`)
			case "missing original":
				stage.roleJSON = nil
			case "changed original":
				stage.roleJSON = bytes.ReplaceAll(want, []byte("original-etag"), []byte("changed-etag"))
			case "canceled":
				cancel()
			case "deadline":
				client.commandTimeout = 50 * time.Millisecond
			case "identity":
				common.account = "foreign@example.com"
			case "number":
				common.projectNumber = "987654321"
			}
			got, err := provider.readOriginalHostRoleUncached(ctx, common, stage)
			if fault == "none" {
				if err != nil || !bytes.Equal(got, want) || calls != 1 {
					t.Fatal("canonical original role changed", err)
				}
			} else if err == nil || got != nil {
				t.Fatal("unsafe role accepted", fault)
			}
			if (fault == "canceled" || fault == "identity" || fault == "number") && calls != 0 {
				t.Fatal("invalid identity dispatched")
			}
		})
	}
}

func TestGoogleOriginalHostRoleReadbackCacheAndDrift(t *testing.T) {
	var raw string
	calls := 0
	client := inheritedRoleClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return inheritedRoleHTTPResponse(req, raw, 200), nil
	}))
	provider, stage, good := googleHostRoleFixture(t, client)
	raw = good
	client.reuseIdentities()
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	want := bytes.Clone(stage.roleJSON)
	stage.roleJSON = nil
	got, err := provider.verifyHostRole(context.Background(), common, stage, []byte(good))
	if err != nil || !bytes.Equal(got, want) || !bytes.Equal(stage.roleJSON, want) || calls != 1 {
		t.Fatal("creation evidence/readback changed", err, calls)
	}
	got[0] = '!'
	check := func(count int, rejected bool) {
		t.Helper()
		got, err := provider.readOriginalHostRole(context.Background(), common, stage)
		if calls != count || (err != nil) != rejected || (rejected && got != nil) || (!rejected && !bytes.Equal(got, want)) {
			t.Fatal("cache or original identity changed", err, calls)
		}
	}
	check(1, false)
	noteProviderMutation("iam")
	check(2, false)
	provider.forgetChecks()
	check(3, false)
	raw = strings.ReplaceAll(good, "original-etag", "changed-etag")
	noteProviderMutation("all")
	check(4, true)
	raw = good
	client.forgetReads()
	check(5, false)
}
