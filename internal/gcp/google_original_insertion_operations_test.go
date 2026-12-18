// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"net/http"
	"strings"
	"testing"
)

func TestGoogleOriginalInsertionOperationsCanonicalEvidence(t *testing.T) {
	for _, kind := range []bootstrap.IntentKind{bootstrap.IntentNetwork, bootstrap.IntentSubnet} {
		t.Run(string(kind), func(t *testing.T) {
			intent, target := networkIntent(kind), networkTarget(t)
			resources, err := expectedNetworkResources(intent, networkStepResources(kind), target)
			if err != nil {
				t.Fatal(err)
			}
			expected := resources[0]
			scope := googleOperationScope{kind: "global"}
			rows, created := networkInsertionFixture(), networkCreationFixture()
			if kind == bootstrap.IntentSubnet {
				scope = googleOperationScope{kind: "regions", location: "us-central1"}
				rows, created = subnetInsertionFixture(), subnetCreationFixture()
			}
			var operations []networkInsertionWire
			if json.Unmarshal([]byte(rows), &operations) != nil || len(operations) != 1 {
				t.Fatal("operation fixture")
			}
			operationID := operations[0].ID
			var creation []networkCreationWire
			if json.Unmarshal([]byte(created), &creation) != nil || len(creation) != 1 {
				t.Fatal("creation fixture")
			}
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", networkTestAccount), identityProjectFixture, 200)
			base, calls := r.base, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				path, _ := scope.path()
				filter := "id eq " + operationID
				if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/"+path+"/operations" || req.URL.Query().Get("filter") != filter || req.URL.Query().Get("fields") != "items(id,name,selfLink,targetId,targetLink,operationType,status,user,insertTime,endTime,error),nextPageToken,warning(code)" {
					t.Fatal("wrong insertion capability")
				}
				if calls == 1 {
					return inheritedRoleHTTPResponse(req, `{"nextPageToken":"second"}`, 200), nil
				}
				if calls != 2 || req.URL.Query().Get("pageToken") != "second" {
					t.Fatal("pagination or retry")
				}
				return inheritedRoleHTTPResponse(req, `{"items":`+rows+`}`, 200), nil
			})
			raw, err := r.originalInsertionOperations(context.Background(), googleIdentityTarget{Account: networkTestAccount, Project: "example-project", ProjectNumber: "123456789"}, scope, expected.resource.ProviderID, operationID)
			if err != nil {
				t.Fatal("native list", err)
			}
			want, e := verifyNetworkInsertion([]byte(rows), expected, creation[0], fixedClock(), fixedClock())
			got, e2 := verifyNetworkInsertion(raw, expected, creation[0], fixedClock(), fixedClock())
			a, _ := json.Marshal(want)
			b, _ := json.Marshal(got)
			if e != nil || e2 != nil || !bytes.Equal(a, b) || calls != 2 {
				t.Fatal("canonical insertion proof changed", e, e2)
			}
		})
	}
}

func TestGoogleOriginalInsertionOperationsRejectPartial(t *testing.T) {
	for _, fault := range []string{"denied", "late denied", "unknown", "null", "duplicate", "case", "cycle", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base, calls := r.base, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				body, status := `{"items":`+networkInsertionFixture()+`}`, 200
				switch fault {
				case "denied":
					status = 403
					body = `{"error":{"message":"SYNTHETIC_SECRET"}}`
				case "late denied":
					if calls == 1 {
						body = `{"nextPageToken":"second"}`
					} else {
						status = 403
						body = `{}`
					}
				case "unknown":
					body = `{"items":[{"unexpected":true}]}`
				case "null":
					body = `{"items":null}`
				case "duplicate":
					body = `{"items":[{"id":"1","id":"2"}]}`
				case "case":
					body = `{"items":[{"TargetId":"1"}]}`
				case "cycle":
					body = `{"nextPageToken":"same"}`
				case "cancel":
					cancel()
					return nil, req.Context().Err()
				}
				return inheritedRoleHTTPResponse(req, body, status), nil
			})
			raw, err := r.originalInsertionOperations(ctx, googleIdentityTarget{Account: "operator@example.com", Project: "example-project"}, googleOperationScope{kind: "global"}, "projects/example-project/global/networks/ctrldb-test-vpc", "1001")
			want := 1
			if fault == "cycle" || fault == "late denied" {
				want = 2
			}
			if err == nil || len(raw) != 0 || calls != want || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("partial insertion evidence or retry", err, calls)
			}
		})
	}
}

func TestGoogleOriginalInsertionOperationsRejectInvalidID(t *testing.T) {
	for _, id := range []string{"", "0", "-1", "1001 OR targetId=2", "18446744073709551616"} {
		r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
		r.base = identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("invalid ID dispatched"); return nil, nil })
		if _, err := r.originalInsertionOperations(context.Background(), googleIdentityTarget{Account: "operator@example.com", Project: "example-project"}, googleOperationScope{kind: "global"}, "projects/example-project/global/networks/ctrldb-test-vpc", id); err == nil {
			t.Fatal("invalid ID accepted")
		}
	}
}

func TestGoogleOriginalInsertionRejectMixedSelectors(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	r.base = identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("mixed selector dispatched"); return nil, nil })
	_, err := r.targetOperationInventory(context.Background(), googleIdentityTarget{Account: "operator@example.com", Project: "example-project", ProjectNumber: "123456789"}, googleOperationScope{kind: "global"}, "projects/example-project/global/networks/example-network", "1001", "2001")
	if err == nil {
		t.Fatal("mixed selectors accepted")
	}
}
