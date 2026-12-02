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

func TestGoogleApplicationSecretRoleBrackets(t *testing.T) {
	withoutIdentityReuse(t)
	for _, fault := range []string{"none", "handover", "role drift", "role permission", "metadata drift", "final identity", "initial identity", "expired", "canceled", "bad profile"} {
		t.Run(fault, func(t *testing.T) {
			r, desired, _, metadata, policy, rows := applicationSecretFixture(t)
			if fault == "handover" {
				rows[0]["state"] = "ENABLED"
				r.EnabledVersions = append(r.EnabledVersions, EscrowVersionClaim{r.Original.Key, rows[0]["name"].(string), strings.Repeat("b", 64)})
			}
			client, sdk := testReadClient(t, "valid", 30*time.Second)
			client.reuseIdentities()
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			id := strings.TrimPrefix(r.Original.Name, "projects/example-project/secrets/")
			role := string(escrowTestJSON(t, escrowRoleFixture(t)))
			meta := string(escrowTestJSON(t, metadata))
			install := func(drift bool) {
				t.Helper()
				second := meta
				if drift && fault == "metadata drift" {
					second = strings.ReplaceAll(meta, "synthetic-etag", "changed-etag")
				}
				values := map[string][]string{
					"iam_roles_describe_" + desired.RoleID(): {role, role, role},
					"secrets_describe_" + id:                 {meta, second},
					"secrets_get-iam-policy_" + id:           {string(escrowTestJSON(t, policy)), string(escrowTestJSON(t, policy))},
					"secrets_versions_list_" + id:            {string(escrowTestJSON(t, rows)), string(escrowTestJSON(t, rows))},
					"secrets_versions_describe_latest":       {string(escrowTestJSON(t, rows[1])), string(escrowTestJSON(t, rows[1]))},
				}
				for key, values := range values {
					scriptResponseSequence(t, sdk, key, values...)
					if err := os.Remove(filepath.Join(sdk, "responses", key+".count")); err != nil && !os.IsNotExist(err) {
						t.Fatal(err)
					}
				}
			}
			var want ApplicationSecretStateObservation
			if fault == "none" || fault == "handover" {
				install(false)
				var err error
				want, err = client.ObserveApplicationSecretState(context.Background(), "operator@example.invalid", r)
				if err != nil {
					t.Fatal("legacy baseline", err)
				}
			}
			install(true)
			user := strings.ReplaceAll(identityUserFixture, "example.com", "example.invalid")
			if fault == "initial identity" {
				user = strings.ReplaceAll(user, "operator@", "foreign@")
			}
			identity, _ := identityReaderFixture(t, user, identityProjectFixture, 200)
			base := identity.base
			calls := 0
			secretCalls := map[string]int{}
			secret := "/v1/projects/example-project/secrets/" + id
			identity.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "cloudresourcemanager.googleapis.com" && fault == "final identity" && calls == 3 {
					return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200), nil
				}
				if req.URL.Host == "secretmanager.googleapis.com" {
					if req.Method != "GET" {
						t.Fatal("secret mutation", req.Method, req.URL.Path)
					}
					var raw string
					switch req.URL.Path {
					case secret:
						raw = meta
						if fault == "metadata drift" && secretCalls["metadata"] > 0 {
							raw = strings.ReplaceAll(meta, "synthetic-etag", "changed-etag")
						}
						secretCalls["metadata"]++
					case secret + ":getIamPolicy":
						raw = string(escrowTestJSON(t, policy))
						secretCalls["policy"]++
					case secret + "/versions":
						raw = string(escrowTestJSON(t, map[string]any{"versions": rows}))
						secretCalls["versions"]++
					case secret + "/versions/latest":
						raw = string(escrowTestJSON(t, rows[1]))
						secretCalls["latest"]++
					default:
						t.Fatal("unexpected secret request", req.URL.Path)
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
				if fault == "role permission" {
					status = 403
				}
				return inheritedRoleHTTPResponse(req, raw, status), nil
			})
			client.googleIdentity = identity
			before := len(commandLog(t, sdk))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "canceled":
				cancel()
			case "bad profile":
				r.Profile = "unknown"
			case "expired":
				clockCalls := 0
				client.clock = func() time.Time {
					clockCalls++
					if clockCalls > 1 {
						return fixedClock().Add(time.Minute)
					}
					return fixedClock()
				}
			}
			got, err := client.ObserveApplicationSecretState(ctx, "operator@example.invalid", r)
			good := fault == "none" || fault == "handover"
			if good {
				if err != nil || !bytes.Equal(got.JSON(), want.JSON()) || got.SHA256() != want.SHA256() || got.StateSHA256() != want.StateSHA256() || calls != 3 {
					t.Fatal("complete application state changed", err, calls)
				}
			} else if err == nil || got.StateSHA256() != "" || got.SHA256() != "" {
				t.Fatal("unsafe application state accepted", fault)
			}
			delta := strings.Join(commandLog(t, sdk)[before:], "\n")
			for _, forbidden := range []string{"iam roles describe", "secrets ", "versions access", "versions add", "versions disable", "versions destroy", "set-iam-policy"} {
				if strings.Contains(delta, forbidden) {
					t.Fatal("fallback or secret capability exposed")
				}
			}
			if good && (secretCalls["metadata"] != 2 || secretCalls["policy"] != 2 || secretCalls["versions"] != 2 || secretCalls["latest"] != 2) {
				t.Fatal("fresh secret bracket changed", secretCalls)
			}
			if (fault == "canceled" || fault == "bad profile" || fault == "initial identity") && calls != 0 {
				t.Fatal("invalid input reached role provider")
			}
		})
	}
}
