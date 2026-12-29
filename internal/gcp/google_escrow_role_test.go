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

func googleEscrowRoleFixture(t *testing.T, client *ReadClient) (*approvedPrivateNetwork, string) {
	t.Helper()
	definition := IAMRoleDefinition{ID: "ctrldbEscrowWriter", Title: "Escrow writer", Description: "Fictional escrow version writer", Stage: IAMRoleStageGA, Permissions: []string{"secretmanager.versions.add"}}
	raw, err := json.Marshal(iamRoleWire{Name: "projects/example-project/roles/" + definition.ID, Title: definition.Title, Description: definition.Description, Stage: string(definition.Stage), IncludedPermissions: definition.Permissions, Etag: "original-etag"})
	if err != nil {
		t.Fatal(err)
	}
	observed, err := iamParseRole(raw, "example-project", definition.ID)
	if err != nil {
		t.Fatal(err)
	}
	canonical, _ := json.Marshal(observed)
	return &approvedPrivateNetwork{
		owner:  &approvedDeploymentOwnership{store: &deploymentLockStore{read: client}},
		escrow: &deploymentEscrowStage{definition: definition, roleJSON: canonical},
	}, string(raw)
}

func TestGoogleOriginalEscrowRoleCanonicalAndRejections(t *testing.T) {
	for _, fault := range []string{"none", "etag", "permission", "project", "deleted", "disabled", "missing original", "changed original", "denied", "absent", "quota", "canceled", "deadline", "identity", "number"} {
		t.Run(fault, func(t *testing.T) {
			var raw string
			calls := 0
			client := inheritedRoleClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				if calls != 1 || req.Method != "GET" || req.URL.Path != "/v1/projects/example-project/roles/ctrldbEscrowWriter" {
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
			provider, body := googleEscrowRoleFixture(t, client)
			raw = body
			want := bytes.Clone(provider.escrow.roleJSON)
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "etag":
				raw = strings.ReplaceAll(raw, "original-etag", "changed-etag")
			case "permission":
				raw = strings.ReplaceAll(raw, "secretmanager.versions.add", "secretmanager.versions.access")
			case "project":
				raw = strings.ReplaceAll(raw, "projects/example-project", "projects/foreign-project")
			case "deleted":
				raw = strings.ReplaceAll(raw, `"deleted":false`, `"deleted":true`)
			case "disabled":
				raw = strings.ReplaceAll(raw, `"GA"`, `"DISABLED"`)
			case "missing original":
				provider.escrow.roleJSON = nil
			case "changed original":
				provider.escrow.roleJSON = bytes.ReplaceAll(want, []byte("original-etag"), []byte("changed-etag"))
			case "canceled":
				cancel()
			case "deadline":
				client.commandTimeout = 50 * time.Millisecond
			case "identity":
				common.account = "foreign@example.com"
			case "number":
				common.projectNumber = "987654321"
			}
			got, err := provider.readOriginalEscrowRoleUncached(ctx, common)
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

func TestGoogleOriginalEscrowRoleCacheAndFailureRecovery(t *testing.T) {
	var raw string
	calls := 0
	client := inheritedRoleClient(t, identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return inheritedRoleHTTPResponse(req, raw, 200), nil
	}))
	provider, good := googleEscrowRoleFixture(t, client)
	raw = good
	client.reuseIdentities()
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	check := func(count int, rejected bool) {
		t.Helper()
		got, err := provider.readOriginalEscrowRole(context.Background(), common)
		if calls != count || (err != nil) != rejected || (rejected && got != nil) || (!rejected && !bytes.Equal(got, provider.escrow.roleJSON)) {
			t.Fatal("cache or original identity changed", err, calls)
		}
		if len(got) > 0 {
			got[0] = '!'
		}
	}
	check(1, false)
	check(1, false)
	noteProviderMutation("iam")
	check(2, false)
	noteProviderMutation("escrow")
	check(3, false)
	provider.forgetChecks()
	check(4, false)
	raw = strings.ReplaceAll(good, "original-etag", "changed-etag")
	noteProviderMutation("all")
	check(5, true)
	// A failed original-role comparison must not enter the outer check cache.
	raw = good
	client.forgetReads()
	check(6, false)
}
