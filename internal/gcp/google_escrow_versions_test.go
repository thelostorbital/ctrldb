// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const googleEscrowVersionFixture = `{"name":"projects/123456789/secrets/ctrldb-example/versions/1","createTime":"2026-01-01T00:00:00Z","state":1,"etag":"\"fictional\"","clientSpecifiedPayloadChecksum":true,"replicationStatus":{"userManaged":{"replicas":[{"location":"us-central1"}]}}}`

func escrowVersionsTarget() googleEscrowVersionsTarget {
	return googleEscrowVersionsTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, "ctrldb-example"}
}
func escrowVersionsReader(t *testing.T, pages []string, status int) (*googleIdentityReader, *int) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base, calls := r.base, new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "secretmanager.googleapis.com" {
			return base.RoundTrip(req)
		}
		*calls++
		q := req.URL.Query()
		if req.Method != "GET" || req.URL.Path != "/v1/projects/example-project/secrets/ctrldb-example/versions" || q.Get("fields") != googleEscrowVersionsProjection || q.Get("$alt") != "json;enum-encoding=int" || q.Has("filter") || q.Has("pageSize") || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("incorrect list request")
		}
		if *calls > len(pages) {
			t.Fatal("unexpected retry/page", *calls)
		}
		if *calls == 1 && q.Has("pageToken") {
			t.Fatal("initial token")
		}
		if *calls > 1 && q.Get("pageToken") != "next" {
			t.Fatal("lost pagination token")
		}
		return inheritedRoleHTTPResponse(req, pages[*calls-1], status), nil
	})
	return r, calls
}
func TestGoogleEscrowVersionsSDKCompatibility(t *testing.T) {
	raw, err := os.ReadFile("testdata/escrow_versions_sdk_compatibility.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name   string
		Input  []json.RawMessage
		Output string
	}
	if json.Unmarshal(raw, &cases) != nil {
		t.Fatal("invalid SDK fixtures")
	}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			body := string(escrowTestJSON(t, map[string]any{"versions": tc.Input}))
			r, calls := escrowVersionsReader(t, []string{body}, 200)
			got, err := r.escrowVersions(context.Background(), escrowVersionsTarget())
			if tc.Name == "CMEK" {
				if err == nil || len(got) != 0 {
					t.Fatal("unsupported encryption accepted")
				}
				return
			}
			if err != nil || *calls != 1 || string(got) != tc.Output {
				t.Fatalf("SDK bytes differ: %v\ngot %s\nwant %s", err, got, tc.Output)
			}
		})
	}
}
func TestGoogleEscrowVersionsPaginationAndRejection(t *testing.T) {
	valid := `{"versions":[` + googleEscrowVersionFixture + `]}`
	second := strings.Replace(googleEscrowVersionFixture, "versions/1", "versions/2", 1)
	for _, tc := range []struct {
		name   string
		pages  []string
		status int
		valid  bool
		count  int
	}{
		{"one", []string{valid}, 200, true, 1},
		{"empty", []string{`{}`}, 200, true, 0},
		{"pages", []string{`{"versions":[` + googleEscrowVersionFixture + `],"nextPageToken":"next"}`, `{"versions":[` + second + `]}`}, 200, true, 2},
		{"empty first page", []string{`{"nextPageToken":"next"}`, valid}, 200, true, 1},
		{"loop", []string{`{"nextPageToken":"next"}`, `{"nextPageToken":"next"}`}, 200, false, 0},
		{"duplicate version", []string{`{"versions":[` + googleEscrowVersionFixture + `],"nextPageToken":"next"}`, valid}, 200, false, 0},
		{"foreign", []string{strings.Replace(valid, "123456789", "987654321", 1)}, 200, false, 0},
		{"latest", []string{strings.Replace(valid, "versions/1", "versions/latest", 1)}, 200, false, 0},
		{"unknown", []string{strings.Replace(valid, `"etag":`, `"futureField":true,"etag":`, 1)}, 200, false, 0},
		{"alias", []string{strings.Replace(valid, `"state":`, `"State":`, 1)}, 200, false, 0},
		{"nested alias", []string{strings.Replace(valid, `"location":`, `"Location":`, 1)}, 200, false, 0},
		{"duplicate key", []string{strings.Replace(valid, `"state":1`, `"state":1,"state":1`, 1)}, 200, false, 0},
		{"invalid enum", []string{strings.Replace(valid, `"state":1`, `"state":99`, 1)}, 200, false, 0},
		{"null page", []string{`{"versions":null}`}, 200, false, 0},
		{"null row", []string{`{"versions":[null]}`}, 200, false, 0},
		{"trailing", []string{valid + `{}`}, 200, false, 0},
		{"surrogate", []string{strings.Replace(valid, "fictional", `\ud800`, 1)}, 200, false, 0},
		{"invalid utf8", []string{strings.Replace(valid, "fictional", string([]byte{255}), 1)}, 200, false, 0},
		{"size", []string{strings.Repeat(" ", int(readStdoutLimit)+1)}, 200, false, 0},
		{"denied", []string{`{"error":{"message":"sensitive"}}`}, 403, false, 0},
		{"absent", []string{`{}`}, 404, false, 0},
		{"quota", []string{`{}`}, 429, false, 0},
		{"transient", []string{`{}`}, 503, false, 0},
		{"partial", []string{valid}, 206, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, calls := escrowVersionsReader(t, tc.pages, tc.status)
			got, err := r.escrowVersions(context.Background(), escrowVersionsTarget())
			if (err == nil) != tc.valid || *calls != len(tc.pages) {
				t.Fatal("list result", err, *calls)
			}
			if err != nil {
				if len(got) != 0 || strings.Contains(err.Error(), "sensitive") {
					t.Fatal("partial or sensitive evidence")
				}
				return
			}
			var items []json.RawMessage
			if json.Unmarshal(got, &items) != nil || len(items) != tc.count {
				t.Fatal("incomplete inventory")
			}
		})
	}
}
func TestGoogleEscrowVersionsCache(t *testing.T) {
	page := `{"versions":[` + googleEscrowVersionFixture + `]}`
	r, calls := escrowVersionsReader(t, []string{page, page, page, page}, 200)
	// Each read starts a new list; this fixture checks the per-list request separately.
	base := r.base
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "secretmanager.googleapis.com" {
			return base.RoundTrip(req)
		}
		*calls++
		return inheritedRoleHTTPResponse(req, page, 200), nil
	})
	c, _, sdk := googleSnapshotClientFixture(t, r)
	c.reuseIdentities()
	now := runTestNow
	c.clock = func() time.Time { return now }
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	check := func(ctx context.Context, want int) []byte {
		t.Helper()
		raw, err := c.readEscrowVersions(ctx, common, "ctrldb-example")
		if err != nil || *calls != want {
			t.Fatal("cache", err, *calls, want)
		}
		return raw
	}
	first := check(context.Background(), 1)
	saved := bytes.Clone(first)
	first[0] = '!'
	if !bytes.Equal(check(context.Background(), 1), saved) {
		t.Fatal("mutable cached evidence")
	}
	noteProviderMutation("lock")
	check(context.Background(), 1)
	noteProviderMutation("instance")
	check(context.Background(), 2)
	now = now.Add(readDedupWindow)
	check(context.Background(), 3)
	check(withFreshReads(context.Background()), 4)
	denialBase := r.base
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "secretmanager.googleapis.com" {
			return inheritedRoleHTTPResponse(req, `{}`, 403), nil
		}
		return denialBase.RoundTrip(req)
	})
	if raw, err := c.readEscrowVersions(withFreshReads(context.Background()), common, "ctrldb-example"); err == nil || len(raw) != 0 {
		t.Fatal("denial accepted")
	}
	if strings.Contains(strings.Join(providerCommandLog(t, sdk), "\n"), "secrets versions list") {
		t.Fatal("SDK dispatch/fallback")
	}
}
func TestGoogleEscrowVersionsConnected(t *testing.T) {
	for _, single := range []bool{false, true} {
		for _, fault := range []string{"none", "drift", "late denial", "invalid claim", "canceled"} {
			t.Run(strings.Join([]string{map[bool]string{false: "full", true: "step"}[single], fault}, "/"), func(t *testing.T) {
				request, desired := escrowMetadataFixture(t)
				if single {
					request.Versions = request.Versions[:1]
				}
				c, sdk := testReadClient(t, "valid", 30*time.Second)
				if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
					t.Fatal(err)
				}
				r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "example.com", "example.invalid"), identityProjectFixture, 200)
				base, calls := r.base, 0
				bodies := map[string][]map[string]any{}
				for i, target := range desired.Secrets() {
					if i >= len(request.Versions) {
						break
					}
					rows := escrowVersionListFixture(t, request.Versions[i])
					bodies["/v1/"+target.Name+"/versions"] = rows
					body := string(escrowTestJSON(t, rows))
					scriptResponseSequence(t, sdk, "secrets_versions_list_"+strings.TrimPrefix(target.Name, "projects/example-project/secrets/"), body, body)
				}
				r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.Host != "secretmanager.googleapis.com" {
						return base.RoundTrip(req)
					}
					calls++
					rows := bodies[req.URL.Path]
					if len(rows) == 0 {
						t.Fatal("wrong parent")
					}
					if calls == len(request.Versions)+1 {
						switch fault {
						case "drift":
							rows[0]["state"] = "DISABLED"
						case "late denial":
							return inheritedRoleHTTPResponse(req, `{}`, 403), nil
						}
					}
					return inheritedRoleHTTPResponse(req, string(escrowTestJSON(t, map[string]any{"versions": rows})), 200), nil
				})
				c.googleIdentity = r
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if fault == "canceled" {
					cancel()
				}
				if fault == "invalid claim" {
					request.Versions[0].Version = "projects/foreign-project/secrets/other/versions/1"
				}
				observe := c.ObserveEscrowVersions
				if single {
					observe = c.ObserveEscrowStepVersion
				}
				got, err := observe(ctx, "operator@example.invalid", request)
				if fault == "none" {
					if err != nil || calls != 2*len(request.Versions) {
						t.Fatal("incomplete native reads", err, calls)
					}
					// The same provider records served in the SDK's printed
					// form (through the emulated fixture) give identical evidence.
					attachGcloudEmulation(t, c, sdk)
					emulated, err := observe(withFreshReads(context.Background()), "operator@example.invalid", request)
					if err != nil || !bytes.Equal(got.JSON(), emulated.JSON()) || got.SHA256() != emulated.SHA256() {
						t.Fatal("canonical evidence differs", err)
					}
				} else if err == nil || got.SHA256() != "" {
					t.Fatal("invalid observation accepted")
				}
				if (fault == "canceled" || fault == "invalid claim") && calls != 0 {
					t.Fatal("invalid input dispatched")
				}
			})
		}
	}
}

func TestGoogleEscrowVersionsLatePageFailureAndSize(t *testing.T) {
	for _, mode := range []string{"denial", "cumulative size", "malformed", "wrong token"} {
		t.Run(mode, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base, calls := r.base, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "secretmanager.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if calls == 1 {
					raw := `{"versions":[` + googleEscrowVersionFixture + `],"nextPageToken":"next"}`
					if mode == "cumulative size" {
						raw += strings.Repeat(" ", int(readStdoutLimit)/2)
					}
					return inheritedRoleHTTPResponse(req, raw, 200), nil
				}
				if calls != 2 || req.URL.Query().Get("pageToken") != "next" {
					t.Fatal("pagination/retry", calls)
				}
				switch mode {
				case "denial":
					return inheritedRoleHTTPResponse(req, `{"error":{"message":"sensitive"}}`, 403), nil
				case "cumulative size":
					return inheritedRoleHTTPResponse(req, `{}`+strings.Repeat(" ", int(readStdoutLimit)/2), 200), nil
				case "wrong token":
					return inheritedRoleHTTPResponse(req, `{"nextPageToken":42}`, 200), nil
				default:
					return inheritedRoleHTTPResponse(req, `{"Versions":[]}`, 200), nil
				}
			})
			if raw, err := r.escrowVersions(context.Background(), escrowVersionsTarget()); err == nil || len(raw) != 0 || calls != 2 {
				t.Fatal("partial inventory accepted", err, calls)
			}
		})
	}
}
