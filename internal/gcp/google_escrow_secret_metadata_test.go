// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const googleEscrowMetadataFixture = `{"name":"projects/123456789/secrets/ctrldb-example","createTime":"2026-01-01T00:00:00Z","etag":"\"synthetic-etag\"","labels":{"managed-by":"ctrldb","environment":"staging","purpose":"escrow"},"replication":{"userManaged":{"replicas":[{"location":"us-central1"}]}}}`

func escrowMetadataTarget() googleEscrowSecretMetadataTarget {
	return googleEscrowSecretMetadataTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, "ctrldb-example"}
}

func escrowMetadataReader(t *testing.T, raw string, status int) (*googleIdentityReader, *int) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base, calls := r.base, new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "secretmanager.googleapis.com" {
			return base.RoundTrip(req)
		}
		*calls++
		if req.Method != "GET" || req.URL.Path != "/v1/projects/example-project/secrets/ctrldb-example" || len(req.URL.Query()) != 1 || req.URL.Query().Get("$alt") != "json;enum-encoding=int" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("incorrect metadata request")
		}
		return inheritedRoleHTTPResponse(req, raw, status), nil
	})
	return r, calls
}

func TestGoogleEscrowMetadataRepresentationAndFailures(t *testing.T) {
	for _, test := range []struct {
		name, raw string
		status    int
		valid     bool
	}{
		{"valid", googleEscrowMetadataFixture, 200, true},
		{"SDK null omission", strings.Replace(googleEscrowMetadataFixture, `"etag":`, `"annotations":null,"topics":[],"etag":`, 1), 200, true},
		{"active state", strings.Replace(googleEscrowMetadataFixture, `"etag":`, `"state":1,"etag":`, 1), 200, true},
		{"inactive state", strings.Replace(googleEscrowMetadataFixture, `"etag":`, `"state":2,"etag":`, 1), 200, false},
		{"denied", `{"error":{"message":"sensitive"}}`, 403, false},
		{"absent", `{}`, 404, false},
		{"quota", `{}`, 429, false},
		{"transient", `{}`, 503, false},
		{"partial", googleEscrowMetadataFixture, 206, false},
		{"null", `null`, 200, false},
		{"unknown", strings.Replace(googleEscrowMetadataFixture, `"etag":`, `"futureField":true,"etag":`, 1), 200, false},
		{"expiry", strings.Replace(googleEscrowMetadataFixture, `"etag":`, `"expireTime":"2027-01-01T00:00:00Z","etag":`, 1), 200, false},
		{"automatic", strings.Replace(googleEscrowMetadataFixture, `"userManaged":{"replicas":[{"location":"us-central1"}]}`, `"automatic":{}`, 1), 200, false},
		{"alias", strings.Replace(googleEscrowMetadataFixture, `"name":`, `"Name":`, 1), 200, false},
		{"duplicate", strings.Replace(googleEscrowMetadataFixture, `"purpose":"escrow"`, `"purpose":"escrow","purpose":"escrow"`, 1), 200, false},
		{"trailing", googleEscrowMetadataFixture + `{}`, 200, false},
		{"surrogate", strings.Replace(googleEscrowMetadataFixture, `"staging"`, `"\ud800"`, 1), 200, false},
		{"oversized", strings.Repeat(" ", int(readStdoutLimit)+1), 200, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			r, calls := escrowMetadataReader(t, test.raw, test.status)
			raw, err := r.escrowSecretMetadata(context.Background(), escrowMetadataTarget())
			if (err == nil) != test.valid || *calls != 1 || err != nil && (len(raw) != 0 || strings.Contains(err.Error(), "sensitive")) {
				t.Fatal("metadata failure/retry", err, *calls)
			}
			if !test.valid {
				return
			}
			created, _ := time.Parse(time.RFC3339, "2026-01-01T00:00:00Z")
			identity := EscrowSinkIdentity{"root", "projects/example-project/secrets/ctrldb-example", created}
			got, err := parseEscrowSink(raw, identity, "123456789", "staging", []string{"us-central1"})
			want, wantErr := parseEscrowSink([]byte(googleEscrowMetadataFixture), identity, "123456789", "staging", []string{"us-central1"})
			if err != nil || wantErr != nil || got != want {
				t.Fatal("canonical metadata changed", err, wantErr)
			}
		})
	}
}

func TestGoogleEscrowMetadataStableCacheAndNoFallback(t *testing.T) {
	r, calls := escrowMetadataReader(t, googleEscrowMetadataFixture, 200)
	c, sdk := googleSnapshotClientFixture(t, r)
	c.reuseIdentities()
	now := runTestNow
	c.clock = func() time.Time { return now }
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	check := func(ctx context.Context, want int) []byte {
		t.Helper()
		raw, err := c.readEscrowSecretMetadata(ctx, common, "ctrldb-example")
		if err != nil || len(raw) == 0 || *calls != want {
			t.Fatal("cache", err, *calls, want)
		}
		return raw
	}
	first := check(context.Background(), 1)
	copyFirst := append([]byte(nil), first...)
	first[0] = 'x'
	if !reflect.DeepEqual(check(context.Background(), 1), copyFirst) {
		t.Fatal("mutable cache")
	}
	now = now.Add(10 * time.Minute)
	check(context.Background(), 1)
	noteProviderMutation("lock")
	check(context.Background(), 1)
	noteProviderMutation("instance")
	check(context.Background(), 1)
	noteProviderMutation("iam")
	check(context.Background(), 2)
	noteProviderMutation("escrow")
	check(context.Background(), 3)
	check(withFreshReads(context.Background()), 4)
	if strings.Contains(strings.Join(providerCommandLog(t, sdk), "\n"), "secrets describe ") {
		t.Fatal("SDK dispatched")
	}
	base := r.base
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "secretmanager.googleapis.com" {
			return inheritedRoleHTTPResponse(req, `{}`, 403), nil
		}
		return base.RoundTrip(req)
	})
	if raw, err := c.readEscrowSecretMetadata(withFreshReads(context.Background()), common, "ctrldb-example"); err == nil || len(raw) != 0 {
		t.Fatal("denial accepted")
	}
	if strings.Contains(strings.Join(providerCommandLog(t, sdk), "\n"), "secrets describe ") {
		t.Fatal("SDK fallback")
	}
}

func TestGoogleEscrowSinksFreshNativeObservation(t *testing.T) {
	for _, fault := range []string{"none", "drift", "replacement", "foreign", "late denial", "unknown field", "expired", "canceled", "invalid claim"} {
		t.Run(fault, func(t *testing.T) {
			request, desired := escrowMetadataFixture(t)
			client, sdk := testReadClient(t, "valid", 30*time.Second)
			client.reuseIdentities()
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "example.com", "example.invalid"), identityProjectFixture, 200)
			base, calls := r.base, 0
			claims := []EscrowSinkIdentity{}
			bodies := map[string][]byte{}
			for _, target := range desired.Secrets() {
				id := EscrowSinkIdentity{target.Key, target.Name, fixedClock().Add(-time.Minute)}
				claims = append(claims, id)
				raw := escrowTestJSON(t, escrowSinkFixture(id))
				bodies["/v1/"+target.Name] = raw
				key := "secrets_describe_" + strings.TrimPrefix(target.Name, "projects/example-project/secrets/")
				scriptResponseSequence(t, sdk, key, string(raw), string(raw))
			}
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "secretmanager.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				raw := bodies[req.URL.Path]
				if len(raw) == 0 || req.Method != "GET" || len(req.URL.Query()) != 1 || req.URL.Query().Get("$alt") != "json;enum-encoding=int" {
					t.Fatal("unexpected metadata request")
				}
				if calls == 5 {
					var value map[string]any
					if err := json.Unmarshal(raw, &value); err != nil {
						t.Fatal(err)
					}
					switch fault {
					case "drift":
						value["etag"] = `"changed"`
					case "replacement":
						value["createTime"] = fixedClock().Format(time.RFC3339Nano)
					case "foreign":
						value["name"] = "projects/987654321/secrets/foreign"
					case "unknown field":
						value["futureField"] = true
					case "late denial":
						return inheritedRoleHTTPResponse(req, `{}`, 403), nil
					}
					raw = escrowTestJSON(t, value)
				}
				return inheritedRoleHTTPResponse(req, string(raw), 200), nil
			})
			client.googleIdentity = r
			if fault == "expired" {
				n := 0
				client.clock = func() time.Time {
					n++
					if n > 1 {
						return fixedClock().Add(time.Hour)
					}
					return fixedClock()
				}
			}
			if fault == "invalid claim" {
				claims[0].Name = "projects/foreign-project/secrets/other"
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			got, err := client.ObserveEscrowSinks(ctx, "operator@example.invalid", request.Configuration, claims)
			if fault == "none" {
				if err != nil || calls != 8 || !got.Matches("operator@example.invalid", desired, fixedClock()) {
					t.Fatal("native observation incomplete", err, calls)
				}
				// The same provider records served in the SDK's printed form
				// (through the emulated fixture) give identical evidence.
				attachGcloudEmulation(t, client, sdk)
				emulated, err := client.ObserveEscrowSinks(withFreshReads(context.Background()), "operator@example.invalid", request.Configuration, claims)
				if err != nil || !reflect.DeepEqual(got.JSON(), emulated.JSON()) || got.SHA256() != emulated.SHA256() {
					t.Fatal("canonical evidence depends on the response form", err)
				}
			} else if err == nil || got.SHA256() != "" {
				t.Fatal("partial/stale evidence accepted", fault, calls)
			}
			if fault == "canceled" || fault == "invalid claim" {
				if calls != 0 {
					t.Fatal("invalid request dispatched")
				}
			} else if fault != "none" && fault != "expired" && calls != 5 {
				t.Fatal("did not stop at changed observation", calls)
			}
		})
	}
}
