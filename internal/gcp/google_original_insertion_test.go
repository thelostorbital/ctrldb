// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"net/http"
	"strings"
	"testing"
)

func TestGoogleOriginalInsertionCleanupCustody(t *testing.T) {
	for _, fault := range []string{"none", "denied", "malformed", "absent", "operation ID", "operation name", "target ID", "target link", "pending", "user", "identity drift", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			item := deletionItem(t)
			proof := item.record.CreationEvidence
			c, fake := testNetworkClient(t)
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", networkTestAccount), identityProjectFixture, 200)
			c.googleIdentity = r
			base, calls := r.base, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "cloudresourcemanager.googleapis.com" && calls > 0 && fault == "identity drift" {
					return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200), nil
				}
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if req.Method != "GET" || !strings.HasSuffix(req.URL.Path, "/global/operations") || req.URL.Query().Get("filter") != "id eq "+proof.OperationID || req.URL.Query().Get("fields") != googleInsertionOperationsProjection {
					t.Fatal("unsafe original insertion read")
				}
				rows, status := networkInsertionFixture(), 200
				switch fault {
				case "denied":
					status = 403
				case "malformed":
					rows = `null`
				case "absent":
					rows = `[]`
				case "operation ID":
					rows = strings.ReplaceAll(rows, `"id":"`+proof.OperationID+`"`, `"id":"9999"`)
				case "operation name":
					rows = strings.ReplaceAll(rows, proof.OperationName, "operation-other")
				case "target ID":
					rows = strings.ReplaceAll(rows, `"targetId":"`+proof.IncarnationID+`"`, `"targetId":"9999"`)
				case "target link":
					rows = strings.ReplaceAll(rows, "networks/ctrldb-test-vpc", "networks/other-network")
				case "pending":
					rows = strings.ReplaceAll(rows, "DONE", "RUNNING")
				case "user":
					rows = strings.ReplaceAll(rows, networkTestAccount, "other@example.com")
				case "cancel":
					cancel()
					return nil, ctx.Err()
				}
				return inheritedRoleHTTPResponse(req, `{"items":`+rows+`}`, status), nil
			})
			approvals := 0
			var err error
			if fault == "none" {
				err = c.verifyOriginalNetworkInsertion(ctx, item.expected, proof)
			} else {
				_, err = c.deleteRecordedNetwork(ctx, item, func() error { approvals++; return nil })
			}
			if len(fake.calls) != 0 || approvals != 0 || calls != 1 {
				t.Fatal("ownership failure reached cleanup mutation", approvals, len(fake.calls), calls)
			}
			if fault == "none" {
				if err != nil {
					t.Fatal("original proof rejected", err)
				}
				return
			}
			kind := NetworkFailureUnverified
			switch fault {
			case "denied", "identity drift", "cancel":
				kind = NetworkFailureProcess
			}
			assertNetworkFailure(t, fault, err, kind, domain.MutationNotOccurred)
		})
	}
}
