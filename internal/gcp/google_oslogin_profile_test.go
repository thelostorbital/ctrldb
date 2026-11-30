// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

const googleOSLoginFixture = `{"name":"123456789012345678901","posixAccounts":[{"primary":true,"username":"operator_example_invalid","uid":"1001234567","gid":"1001234567","operatingSystemType":"LINUX"}]}`

func osloginProfileTarget() googleIdentityTarget {
	return googleIdentityTarget{"operator@example.com", "example-project", "123456789"}
}
func osloginProfileReader(t *testing.T, raw string, status int) (*googleIdentityReader, *int) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base, calls := r.base, new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "oslogin.googleapis.com" {
			return base.RoundTrip(req)
		}
		*calls++
		q := req.URL.Query()
		if req.Method != "GET" || req.URL.Path != "/v1/users/operator@example.com/loginProfile" || len(q) != 2 || q.Get("fields") != "name,posixAccounts" || q.Get("$alt") != "json;enum-encoding=int" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("incorrect profile request")
		}
		return inheritedRoleHTTPResponse(req, raw, status), nil
	})
	return r, calls
}
func TestGoogleOSLoginProfileSDKCompatibility(t *testing.T) {
	raw, err := os.ReadFile("testdata/oslogin_profile_sdk_compatibility.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		Name   string
		Input  json.RawMessage
		Output string
	}
	if json.Unmarshal(raw, &rows) != nil {
		t.Fatal("invalid SDK fixture")
	}
	for _, row := range rows {
		t.Run(row.Name, func(t *testing.T) {
			_, wantCanonical, wantErr := parseOSLoginProfile([]byte(row.Output))
			r, calls := osloginProfileReader(t, string(row.Input), 200)
			got, err := r.osloginProfile(context.Background(), osloginProfileTarget())
			if (err == nil) != (wantErr == nil) || *calls != 1 {
				t.Fatal("domain result changed", err, wantErr, *calls)
			}
			if wantErr != nil {
				if len(got) != 0 {
					t.Fatal("invalid profile returned")
				}
				return
			}
			_, canonical, err := parseOSLoginProfile(got)
			if err != nil || !bytes.Equal(canonical, wantCanonical) || string(got) != row.Output {
				t.Fatalf("SDK representation changed: %v\ngot %s\nwant %s", err, got, row.Output)
			}
		})
	}
}
func TestGoogleOSLoginProfileRejectsMalformedProvider(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		status    int
	}{
		{"unknown", strings.Replace(googleOSLoginFixture, `"name":`, `"unknown":true,"name":`, 1), 200},
		{"keys", strings.Replace(googleOSLoginFixture, `"name":`, `"sshPublicKeys":{},"name":`, 1), 200},
		{"alias", strings.Replace(googleOSLoginFixture, `"uid":`, `"Uid":`, 1), 200},
		{"duplicate", strings.Replace(googleOSLoginFixture, `"primary":true`, `"primary":true,"primary":true`, 1), 200},
		{"bad scalar", strings.Replace(googleOSLoginFixture, `"uid":"1001234567"`, `"uid":true`, 1), 200},
		{"fractional uid", strings.Replace(googleOSLoginFixture, `"uid":"1001234567"`, `"uid":1.5`, 1), 200},
		{"null", `null`, 200},
		{"null accounts", strings.Replace(googleOSLoginFixture, `[{"primary":true,"username":"operator_example_invalid","uid":"1001234567","gid":"1001234567","operatingSystemType":"LINUX"}]`, `null`, 1), 200},
		{"trailing", googleOSLoginFixture + `{}`, 200},
		{"surrogate", strings.Replace(googleOSLoginFixture, `"username":`, `"shell":"\ud800","username":`, 1), 200},
		{"utf8", strings.Replace(googleOSLoginFixture, "operator_example_invalid", string([]byte{255}), 1), 200},
		{"bound", strings.Repeat(" ", int(readStdoutLimit)+1), 200},
		{"denied", `{"error":{"message":"sensitive"}}`, 403}, {"absent", `{}`, 404}, {"quota", `{}`, 429}, {"transient", `{}`, 503}, {"partial", googleOSLoginFixture, 206},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, calls := osloginProfileReader(t, tc.raw, tc.status)
			raw, err := r.osloginProfile(context.Background(), osloginProfileTarget())
			if err == nil || len(raw) != 0 || *calls != 1 || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("invalid response/retry", err, *calls)
			}
		})
	}
}
func TestGoogleOSLoginProfileCanonicalSizeBound(t *testing.T) {
	// Raw compact provider data is under64KiB, but the preserved SDK printer
	// pushes this supported optional field over the domain limit.
	var fields map[string]any
	if json.Unmarshal([]byte(googleOSLoginFixture), &fields) != nil {
		t.Fatal("fixture")
	}
	account := fields["posixAccounts"].([]any)[0].(map[string]any)
	account["gecos"] = ""
	overhead := len(escrowTestJSON(t, fields))
	account["gecos"] = strings.Repeat("a", 65520-overhead)
	raw := escrowTestJSON(t, fields)
	if len(raw) >= 65536 {
		t.Fatal("test fixture no longer under compact bound")
	}
	r, _ := osloginProfileReader(t, string(raw), 200)
	if got, err := r.osloginProfile(context.Background(), osloginProfileTarget()); err == nil || len(got) != 0 {
		t.Fatal("SDK output limit widened")
	}
}
func TestGoogleOSLoginProfileConnected(t *testing.T) {
	for _, fault := range []string{"none", "drift", "denied", "wrong account", "canceled", "expired"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk := testReadClient(t, "valid", 5*time.Second)
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "example.com", "example.invalid"), identityProjectFixture, 200)
			base, calls := r.base, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "oslogin.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if req.URL.Path != "/v1/users/operator@example.invalid/loginProfile" || req.URL.Query().Has("projectId") || req.URL.Query().Has("systemId") {
					t.Fatal("changed profile scope")
				}
				raw := helperOutput("compute os-login describe-profile")
				if calls == 2 {
					switch fault {
					case "drift":
						raw = strings.Replace(raw, "1001234567", "1001234568", 1)
					case "denied":
						return inheritedRoleHTTPResponse(req, `{}`, 403), nil
					}
				}
				return inheritedRoleHTTPResponse(req, raw, 200), nil
			})
			c.googleIdentity = r
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			if fault == "expired" {
				ticks := 0
				c.clock = func() time.Time {
					ticks++
					if ticks > 1 {
						return fixedClock().Add(time.Hour)
					}
					return fixedClock()
				}
			}
			account := "operator@example.invalid"
			if fault == "wrong account" {
				account = "foreign@example.invalid"
			}
			got, err := c.ObserveOSLoginProfile(ctx, account, "example-project")
			if fault == "none" {
				if err != nil || calls != 2 {
					t.Fatal("native profile", err, calls)
				}
				// Known answer: the identity binds the canonical provider profile to
				// the requested account and project for one evidence window.
				_, canonical, err := parseOSLoginProfile([]byte(helperOutput("compute os-login describe-profile")))
				bound, _ := json.Marshal(struct {
					Account, Project string
					Profile          json.RawMessage
				}{account, "example-project", canonical})
				sum := sha256.Sum256(bound)
				if err != nil || got.SHA256() != hex.EncodeToString(sum[:]) || got.userID != "123456789012345678901" || got.Username() != "operator_example_invalid" || got.UID() != 1001234567 || got.GID() != 1001234567 || !got.observedAt.Equal(fixedClock()) || !got.validUntil.Equal(fixedClock().Add(time.Minute)) || !got.FreshFor(account, "example-project", fixedClock()) || got.FreshFor(account, "other-project", fixedClock()) {
					t.Fatal("identity/hash changed", err)
				}
			} else if err == nil || got.SHA256() != "" {
				t.Fatal("invalid profile observation")
			}
			if (fault == "canceled" || fault == "wrong account") && calls != 0 {
				t.Fatal("invalid identity dispatched")
			}
			if fault != "none" && fault != "canceled" && strings.Contains(strings.Join(providerCommandLog(t, sdk), "\n"), "compute os-login") {
				t.Fatal("SDK fallback")
			}
		})
	}
}
func TestGoogleOSLoginProfileCache(t *testing.T) {
	r, calls := osloginProfileReader(t, googleOSLoginFixture, 200)
	c, _, sdk := googleSnapshotClientFixture(t, r)
	c.reuseIdentities()
	now := runTestNow
	c.clock = func() time.Time { return now }
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	check := func(ctx context.Context, want int) []byte {
		t.Helper()
		raw, err := c.readOSLoginProfile(ctx, common)
		if err != nil || *calls != want {
			t.Fatal("cache", err, *calls, want)
		}
		return raw
	}
	first := check(context.Background(), 1)
	saved := bytes.Clone(first)
	first[0] = '!'
	if !bytes.Equal(check(context.Background(), 1), saved) {
		t.Fatal("mutable cache")
	}
	noteProviderMutation("lock")
	check(context.Background(), 1)
	noteProviderMutation("instance")
	check(context.Background(), 2)
	now = now.Add(readDedupWindow)
	check(context.Background(), 3)
	check(withFreshReads(context.Background()), 4)
	base := r.base
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "oslogin.googleapis.com" {
			return inheritedRoleHTTPResponse(req, `{}`, 403), nil
		}
		return base.RoundTrip(req)
	})
	if raw, err := c.readOSLoginProfile(withFreshReads(context.Background()), common); err == nil || len(raw) != 0 {
		t.Fatal("denied profile accepted")
	}
	if strings.Contains(strings.Join(providerCommandLog(t, sdk), "\n"), "compute os-login") {
		t.Fatal("SDK dispatch/fallback")
	}
}
