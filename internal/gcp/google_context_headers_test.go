// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/googleapis/gax-go/v2/callctx"
	"google.golang.org/grpc/metadata"
)

func TestGoogleIdentityRejectsCallerProviderHeadersBeforeIO(t *testing.T) {
	for _, source := range []string{"gax", "grpc"} {
		for _, header := range []string{"authorization", "x-goog-user-project", "x-http-method-override", "cookie", "x-goog-request-params", "x-goog-api-key"} {
			t.Run(source+"/"+header, func(t *testing.T) {
				r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
				base := r.base
				calls, policyCalls := 0, 0
				r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					calls++
					if req.URL.Host == "secretmanager.googleapis.com" {
						policyCalls++
						return inheritedRoleHTTPResponse(req, nativeSecretPolicyFixture, 200), nil
					}
					return base.RoundTrip(req)
				})
				ctx := context.Background()
				if source == "gax" {
					ctx = callctx.SetHeaders(ctx, header, "fictional-provider-override")
				} else {
					ctx = metadata.NewOutgoingContext(ctx, metadata.Pairs(header, "fictional-provider-override"))
				}
				target := googleEscrowSecretPolicyTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, "ctrldb-example"}
				raw, err := r.escrowSecretPolicy(ctx, target)
				if err == nil || len(raw) != 0 || calls != 0 || policyCalls != 0 {
					t.Fatal("caller provider headers reached identity/API transport", calls, policyCalls)
				}
				if strings.Contains(err.Error(), "fictional-provider-override") {
					t.Fatal("rejected context header leaked in diagnostic")
				}
			})
		}
	}
}

func TestGoogleIdentityPreparedCredentialsRejectCallerHeaders(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	target := googleIdentityTarget{"operator@example.com", "example-project", "123456789"}
	creds, err := r.identityCredentials(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	base, calls := r.base, 0
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return base.RoundTrip(req)
	})
	for _, ctx := range []context.Context{
		callctx.SetHeaders(context.Background(), "authorization", "fictional-override"),
		metadata.NewOutgoingContext(context.Background(), metadata.Pairs("x-goog-user-project", "foreign-project")),
	} {
		if got, err := r.readWithCredentials(ctx, target, creds); err == nil || got != (googleProjectIdentity{}) || calls != 0 {
			t.Fatal("prepared credential route bypassed context admission", calls)
		}
		if got, err := r.identityCredentials(ctx, target); err == nil || got != nil || calls != 0 {
			t.Fatal("cached credentials bypassed context admission", calls)
		}
	}
}

func TestGoogleIdentityContextPreservesOrdinaryValuesAndDeadlines(t *testing.T) {
	type traceKey struct{}
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), traceKey{}, "fictional-trace"), time.Second)
	defer cancel()
	ctx = callctx.SetHeaders(ctx)
	ctx = metadata.NewOutgoingContext(ctx, metadata.MD{})
	ctx = metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "incoming-only"))
	if !validGoogleRequestContext(ctx) || ctx.Value(traceKey{}) != "fictional-trace" {
		t.Fatal("ordinary context state rejected or changed")
	}
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	identity, err := r.Read(ctx, googleIdentityTarget{"operator@example.com", "example-project", "123456789"})
	if err != nil || identity.Account != "operator@example.com" || identity.ProjectNumber != "123456789" {
		t.Fatal("clean context identity unavailable", err)
	}
	if _, ok := ctx.Deadline(); !ok {
		t.Fatal("deadline lost")
	}
	cancel()
	for _, invalid := range []context.Context{ctx, nil} {
		if validGoogleRequestContext(invalid) {
			t.Fatal("missing or canceled context accepted")
		}
	}
}

func TestGoogleIdentityProviderHeadersBlockMutation(t *testing.T) {
	for _, ctx := range []context.Context{
		callctx.SetHeaders(context.Background(), "authorization", "fictional-override"),
		callctx.SetHeaders(context.Background(), "x-http-method-override", "POST"),
		metadata.NewOutgoingContext(context.Background(), metadata.Pairs("x-goog-user-project", "foreign-project")),
	} {
		r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
		base, calls := r.base, 0
		r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			calls++
			return base.RoundTrip(req)
		})
		client, runtime, sdk := googleSnapshotClientFixture(t, r)
		before := len(commandLog(t, sdk))
		if raw, err := client.deleteTeardownResource(ctx, runtime, teardownFirewallDeleteTarget()); err == nil || len(raw) != 0 || calls != 0 || len(commandLog(t, sdk)) != before {
			t.Fatal("rejected headers reached a mutation or legacy fallback", calls)
		}
	}
}
