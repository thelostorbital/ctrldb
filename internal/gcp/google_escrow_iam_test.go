// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGoogleEscrowIAMRoleBracketsAndFreshness(t *testing.T) {
	for _, transport := range []string{"google", "legacy"} {
		for _, fault := range []string{"none", "role drift", "policy drift", "permission", "canceled", "expired sinks", "identity"} {
			if transport == "legacy" && fault != "none" && fault != "role drift" && fault != "policy drift" {
				continue
			}
			t.Run(transport+"/"+fault, func(t *testing.T) {
				request, desired := escrowMetadataFixture(t)
				client, sdk := testReadClient(t, "valid", 30*time.Second)
				if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
					t.Fatal(err)
				}
				var identities []EscrowSinkIdentity
				for _, target := range desired.Secrets() {
					identity := EscrowSinkIdentity{target.Key, target.Name, fixedClock().Add(-time.Minute)}
					identities = append(identities, identity)
					name := strings.TrimPrefix(target.Name, "projects/example-project/secrets/")
					raw := string(escrowTestJSON(t, escrowSinkFixture(identity)))
					scriptResponseSequence(t, sdk, "secrets_describe_"+name, raw, raw)
				}
				sinks, err := client.ObserveEscrowSinks(context.Background(), "operator@example.invalid", request.Configuration, identities)
				if err != nil {
					t.Fatal(err)
				}
				role := string(escrowTestJSON(t, escrowRoleFixture(t)))
				roleKey := "iam_roles_describe_" + desired.RoleID()
				install := func(drift bool) {
					t.Helper()
					last := role
					if drift && fault == "role drift" {
						last = strings.ReplaceAll(role, "c3ludGhldGlj", "Y2hhbmdlZA==")
					}
					scriptResponseSequence(t, sdk, roleKey, role, role, last)
					for _, target := range desired.Secrets() {
						name := strings.TrimPrefix(target.Name, "projects/example-project/secrets/")
						key := "secrets_get-iam-policy_" + name
						first := string(escrowTestJSON(t, escrowPolicyFixture(IAMCustomRoleName("example-project", desired.RoleID()), desired.WriterServiceAccount())))
						last := first
						if drift && fault == "policy drift" {
							last = strings.ReplaceAll(first, "c3ludGhldGlj", "Y2hhbmdlZA==")
						}
						scriptResponseSequence(t, sdk, key, first, last)
						if err := os.Remove(filepath.Join(sdk, "responses", key+".count")); err != nil && !os.IsNotExist(err) {
							t.Fatal(err)
						}
					}
					if err := os.Remove(filepath.Join(sdk, "responses", roleKey+".count")); err != nil && !os.IsNotExist(err) {
						t.Fatal(err)
					}
				}
				var want EscrowResourceIAMObservation
				if fault == "none" {
					install(false)
					want, err = client.ObserveEscrowResourceIAM(context.Background(), "operator@example.invalid", request.Configuration, sinks)
					if err != nil {
						t.Fatal("legacy baseline", err)
					}
				}
				install(true)
				calls, policyCalls := 0, 0
				if transport == "google" {
					user := strings.ReplaceAll(identityUserFixture, "example.com", "example.invalid")
					if fault == "identity" {
						user = strings.ReplaceAll(user, "operator@", "foreign@")
					}
					identity, _ := identityReaderFixture(t, user, identityProjectFixture, 200)
					base := identity.base
					identity.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
						if req.URL.Host == "secretmanager.googleapis.com" {
							policyCalls++
							matched := false
							for _, target := range desired.Secrets() {
								if req.URL.Path == "/v1/"+target.Name+":getIamPolicy" {
									matched = true
								}
							}
							if !matched || req.Method != "GET" || req.URL.Query().Get("options.requestedPolicyVersion") != "3" || policyCalls > 8 {
								t.Fatal("wrong secret policy scope or retry")
							}
							raw := string(escrowTestJSON(t, escrowPolicyFixture(IAMCustomRoleName("example-project", desired.RoleID()), desired.WriterServiceAccount())))
							if fault == "policy drift" && policyCalls > 4 {
								raw = strings.ReplaceAll(raw, "c3ludGhldGlj", "Y2hhbmdlZA==")
							}
							return inheritedRoleHTTPResponse(req, raw, 200), nil
						}
						if req.URL.Host != "iam.googleapis.com" {
							return base.RoundTrip(req)
						}
						calls++
						if calls > 3 || req.Method != "GET" || req.URL.Path != "/v1/projects/example-project/roles/"+desired.RoleID() {
							t.Fatal("wrong role bracket or retry")
						}
						raw, status := role, 200
						if fault == "role drift" && calls == 3 {
							raw = strings.ReplaceAll(raw, "c3ludGhldGlj", "Y2hhbmdlZA==")
						}
						if fault == "permission" {
							status = 403
						}
						return inheritedRoleHTTPResponse(req, raw, status), nil
					})
					client.googleIdentity = identity
				}
				client.reuseIdentities()
				before := len(commandLog(t, sdk))
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if fault == "canceled" {
					cancel()
				}
				if fault == "expired sinks" {
					client.clock = func() time.Time { return fixedClock().Add(time.Minute) }
				}
				got, err := client.ObserveEscrowResourceIAM(ctx, "operator@example.invalid", request.Configuration, sinks)
				if fault == "none" {
					if err != nil || !bytes.Equal(got.JSON(), want.JSON()) || got.SHA256() != want.SHA256() || !got.Matches("operator@example.invalid", desired, fixedClock()) {
						t.Fatal("canonical IAM evidence changed", err)
					}
				} else if err == nil || got.SHA256() != "" {
					t.Fatal("unsafe IAM evidence accepted", fault)
				}
				delta := strings.Join(commandLog(t, sdk)[before:], "\n")
				if transport == "google" && (strings.Contains(delta, "iam roles describe") || strings.Contains(delta, "secrets get-iam-policy")) {
					t.Fatal("legacy role or policy fallback")
				}
				if fault == "none" && ((transport == "google" && (calls != 3 || policyCalls != 8)) || (transport == "legacy" && (strings.Count(delta, "iam roles describe ") != 3 || strings.Count(delta, "secrets get-iam-policy ") != 8))) {
					t.Fatal("cached role/policy evidence escaped bracket")
				}
				if (fault == "canceled" || fault == "expired sinks" || fault == "identity") && (calls != 0 || policyCalls != 0) {
					t.Fatal("invalid input reached role or policy provider")
				}
			})
		}
	}
}
