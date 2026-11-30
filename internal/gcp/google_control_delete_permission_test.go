// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const googleDeletePermissionResponse = `{"kind":"storage#testIamPermissionsResponse","permissions":["storage.objects.delete"]}`

func googleDeletePermissionTarget() sdkControlDeletePermissionTarget {
	t := controlDeleteTargetFixture()
	t.Account = "operator@example.com"
	return t
}
func googleDeletePermissionFixture(t *testing.T, raw string, status int) (*googleIdentityReader, *int) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "storage.googleapis.com" {
			return base.RoundTrip(req)
		}
		*calls++
		if req.Method != "GET" || req.URL.EscapedPath() != "/storage/v1/b/example-control/o/locks%2Fexample.json/iam/testPermissions" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("wrong object/identity permission request")
		}
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
	})
	return r, calls
}

func TestGoogleControlDeletePermissionFreshAndCanonical(t *testing.T) {
	r, calls := googleDeletePermissionFixture(t, googleDeletePermissionResponse, 200)
	c, runtime, sdk := googleSnapshotClientFixture(t, r)
	target := googleDeletePermissionTarget()
	reader := backupAccessReader{client: c, common: commandContext{account: target.Account, project: target.Project, projectNumber: target.ProjectNumber}, runtime: runtime, request: c.identitySnapshotRequest()}
	c.reuseIdentities()
	want, err := parseControlDeletePermission([]byte(controlDeletePermissionFixture(t, target)), target)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		got, err := reader.readControlDeletePermission(context.Background(), target)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatal("canonical permission changed", err)
		}
	}
	if *calls != 2 || len(c.identities.entries) != 0 {
		t.Fatal("permission evidence reused")
	}
	if strings.Contains(strings.Join(commandLog(t, sdk), "\n"), "sdk-identity") {
		t.Fatal("legacy API dispatched")
	}
}

func TestGoogleControlDeletePermissionRejectsProviderResponses(t *testing.T) {
	for _, raw := range []string{`{}`, `null`, `[]`, googleDeletePermissionResponse + `{}`, strings.Replace(googleDeletePermissionResponse, `["storage.objects.delete"]`, `[]`, 1), strings.Replace(googleDeletePermissionResponse, `["storage.objects.delete"]`, `null`, 1), strings.Replace(googleDeletePermissionResponse, `["storage.objects.delete"]`, `["storage.objects.get"]`, 1), strings.Replace(googleDeletePermissionResponse, `["storage.objects.delete"]`, `["storage.objects.delete","storage.objects.delete"]`, 1), strings.Replace(googleDeletePermissionResponse, `"kind":`, `"kind":"other","kind":`, 1), strings.Replace(googleDeletePermissionResponse, `"kind":`, `"extra":true,"kind":`, 1), strings.Repeat(" ", 4097)} {
		r, calls := googleDeletePermissionFixture(t, raw, 200)
		got, err := r.controlDeletePermission(context.Background(), googleDeletePermissionTarget())
		if err == nil || len(got) != 0 || *calls != 1 {
			t.Fatal("invalid permission accepted")
		}
	}
	for _, status := range []int{302, 401, 403, 404, 429, 503} {
		r, calls := googleDeletePermissionFixture(t, `{"error":{"message":"sensitive"}}`, status)
		c, runtime, sdk := googleSnapshotClientFixture(t, r)
		target := googleDeletePermissionTarget()
		reader := backupAccessReader{client: c, common: commandContext{account: target.Account, project: target.Project, projectNumber: target.ProjectNumber}, runtime: runtime, request: c.identitySnapshotRequest()}
		got, err := reader.readControlDeletePermission(context.Background(), target)
		if err == nil || got.Response.Permissions != nil || *calls != 1 || strings.Contains(err.Error(), "sensitive") {
			t.Fatal("error hidden, leaked or retried")
		}
		if strings.Contains(strings.Join(commandLog(t, sdk), "\n"), "sdk-identity") {
			t.Fatal("legacy fallback")
		}
	}
}

func TestGoogleControlDeletePermissionIdentityAndBounds(t *testing.T) {
	for _, fault := range []string{"wrong account", "wrong number", "invalid object", "foreign target", "canceled", "deadline", "limit", "runtime", "request", "credential replacement", "target bound"} {
		t.Run(fault, func(t *testing.T) {
			r, calls := googleDeletePermissionFixture(t, googleDeletePermissionResponse, 200)
			c, runtime, _ := googleSnapshotClientFixture(t, r)
			target := googleDeletePermissionTarget()
			reader := backupAccessReader{client: c, common: commandContext{account: target.Account, project: target.Project, projectNumber: target.ProjectNumber}, runtime: runtime, request: c.identitySnapshotRequest()}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "target bound":
				target.Account = "operator@" + strings.Repeat("example.", 600) + "com"
				reader.common.account = target.Account
			case "wrong account":
				target.Account = "other@example.com"
				reader.common.account = target.Account
			case "wrong number":
				target.ProjectNumber = "987654321"
				reader.common.projectNumber = target.ProjectNumber
			case "invalid object":
				target.Environment = "../other"
			case "foreign target":
				target.Project = "foreign-project"
			case "canceled":
				cancel()
			case "deadline":
				reader.request.Timeout = time.Nanosecond
			case "limit":
				reader.request.StdoutLimitBytes = 20
			case "runtime":
				reader.runtime = sdkRuntime{}
			case "request":
				reader.request.Executable = "/foreign"
			case "credential replacement":
				base := r.base
				r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					response, err := base.RoundTrip(req)
					if req.URL.Host == "cloudresourcemanager.googleapis.com" {
						if e := os.WriteFile(r.filename, []byte(`{}`), 0600); e != nil {
							t.Fatal(e)
						}
					}
					return response, err
				})
			}
			got, err := reader.readControlDeletePermission(ctx, target)
			if (err == nil) != (fault == "credential replacement") {
				t.Fatal("invalid evidence decision", fault, err)
			}
			if err != nil && got.Response.Permissions != nil {
				t.Fatal("partial permission escaped")
			}
			wantCalls := 0
			if fault == "limit" || fault == "credential replacement" {
				wantCalls = 1
			}
			if *calls != wantCalls {
				t.Fatal("unexpected storage dispatch", fault, *calls)
			}
		})
	}
}

func TestGoogleControlDeletePermissionHTTPS(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				if mode == "redirect" {
					w.Header().Set("Location", "https://foreign.invalid/private")
					w.WriteHeader(302)
					return
				}
				if mode == "deadline" {
					<-req.Context().Done()
					return
				}
				_, _ = io.WriteString(w, googleDeletePermissionResponse)
			}))
			defer server.Close()
			transport := server.Client().Transport.(*http.Transport).Clone()
			transport.TLSClientConfig.ServerName = "127.0.0.1"
			transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "storage.googleapis.com" {
					return transport.RoundTrip(req)
				}
				return base.RoundTrip(req)
			})
			r.closeIdle = transport.CloseIdleConnections
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			started := time.Now()
			raw, err := r.controlDeletePermission(ctx, googleDeletePermissionTarget())
			if (err == nil) != (mode == "success") || (err != nil && len(raw) != 0) || calls.Load() != 1 || time.Since(started) > time.Second {
				t.Fatal("HTTPS boundary failed", err)
			}
		})
	}
}

func TestGoogleControlDeletePermissionCallerProjection(t *testing.T) {
	fastGoogleContextQuota(t)
	// "fixture" observes through the fixture provider behind the emulated
	// official clients; "google" through an exact Storage permission adapter.
	var baseline []byte
	for _, mode := range []string{"fixture", "google", "missing permission", "kind alias", "permissions alias"} {
		t.Run(mode, func(t *testing.T) {
			c, sdk, a, original, bucket := deploymentControlAccessFixture(t)
			_, probes, err := deploymentControlTarget(a, original, fixedClock())
			if err != nil {
				t.Fatal(err)
			}
			var rows []backupAccessSDKFixture
			for _, p := range probes {
				target := sdkIAMContextTarget{Account: a.Scope().Account, Project: a.Scope().Project, ProjectNumber: "123456789", Probe: p.Probe}
				rows = append(rows, backupAccessSDKFixture{target, iamContextFixture(t, target, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")})
			}
			installBackupAccessSDK(t, c, sdk, rows)
			scriptResponse(t, sdk, "storage_buckets_describe_gs:__"+original.Identity.Name, string(backupBucketJSON(t, bucket)), 0)
			calls := 0
			if mode != "fixture" {
				user, _ := json.Marshal(map[string]any{"email": a.Scope().Account, "verified_email": true})
				r, _ := identityReaderFixture(t, string(user), identityProjectFixture, 200)
				base := r.base
				r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.Host == "policytroubleshooter.googleapis.com" {
						var input struct {
							Tuple googleContextIAMTuple `json:"accessTuple"`
						}
						if json.NewDecoder(req.Body).Decode(&input) != nil {
							t.Fatal("invalid contextual request")
						}
						for _, row := range rows {
							p := row.Target.Probe
							if p.Permission == input.Tuple.Permission && p.FullResourceName == input.Tuple.Resource && p.ResourceName == input.Tuple.Context.Resource.Name {
								raw := googleContextProvider(t, row.Target, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")
								return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
							}
						}
						t.Fatal("unexpected contextual probe")
					}
					if req.URL.Host != "storage.googleapis.com" {
						return base.RoundTrip(req)
					}
					if req.URL.Path == "/storage/v1/b/"+original.Identity.Name {
						if req.Method != "GET" || req.URL.Query().Get("fields") != bucketMetadataFields()+",labels" {
							t.Fatal("unbound bucket read")
						}
						return inheritedRoleHTTPResponse(req, string(backupBucketJSON(t, bucket)), 200), nil
					}
					calls++
					raw := googleDeletePermissionResponse
					if mode == "missing permission" {
						raw = strings.Replace(raw, `["storage.objects.delete"]`, `[]`, 1)
					}
					switch mode {
					case "kind alias":
						raw = strings.Replace(raw, `"kind":`, `"Kind":`, 1)
					case "permissions alias":
						raw = strings.Replace(raw, `"permissions":`, `"Permissions":`, 1)
					}
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
				})
				c.googleIdentity = r
			}
			got, err := c.observeDeploymentControlAccess(context.Background(), a, original)
			if (err == nil) != (mode == "fixture" || mode == "google") {
				t.Fatal("caller admission changed", err)
			}
			if err == nil {
				if mode == "fixture" {
					baseline = bytes.Clone(got.JSON())
				} else if !bytes.Equal(baseline, got.JSON()) {
					t.Fatal("complete control access evidence changed")
				}
				var document struct{ LockDeletePermission controlDeletePermission }
				if json.Unmarshal(got.JSON(), &document) != nil || document.LockDeletePermission.Target.Environment != a.Scope().Environment || !reflect.DeepEqual(document.LockDeletePermission.Response.Permissions, []string{"storage.objects.delete"}) {
					t.Fatal("permission evidence lost")
				}
			} else if len(got.JSON()) != 0 {
				t.Fatal("partial admission escaped")
			}
			if mode != "fixture" && calls != 1 || mode == "fixture" && lockPermissionReads(c) != 1 {
				t.Fatal("caller did not use exact permission adapter")
			}
		})
	}
}

func TestGoogleControlDeletePermissionCapability(t *testing.T) {
	for _, fault := range []string{"method", "host", "scheme", "object", "bucket", "permission", "generation", "quota query", "duplicate", "conditional", "body"} {
		t.Run(fault, func(t *testing.T) {
			calls := 0
			transport := &googleControlDeletePermissionHTTP{target: googleDeletePermissionTarget(), base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) { calls++; return nil, nil })}
			req, _ := http.NewRequest("GET", "https://storage.googleapis.com/storage/v1/b/example-control/o/locks%2Fexample.json/iam/testPermissions?permissions=storage.objects.delete&alt=json&prettyPrint=false", nil)
			switch fault {
			case "method":
				req.Method = "DELETE"
			case "host":
				req.URL.Host = "foreign.invalid"
			case "scheme":
				req.URL.Scheme = "http"
			case "object":
				req.URL.Path = strings.Replace(req.URL.Path, "example.json", "foreign.json", 1)
				req.URL.RawPath = ""
			case "bucket":
				req.URL.Path = strings.Replace(req.URL.Path, "example-control", "foreign-control", 1)
				req.URL.RawPath = ""
			case "permission":
				req.URL.RawQuery = strings.Replace(req.URL.RawQuery, "storage.objects.delete", "storage.buckets.delete", 1)
			case "generation":
				req.URL.RawQuery += "&generation=1"
			case "quota query":
				req.URL.RawQuery += "&userProject=foreign-project"
			case "duplicate":
				req.URL.RawQuery += "&permissions=storage.objects.delete"
			case "conditional":
				req.Header.Set("If-None-Match", "old")
			case "body":
				req.Body = io.NopCloser(strings.NewReader(`{}`))
			}
			if _, err := transport.RoundTrip(req); err == nil || calls != 0 {
				t.Fatal("forbidden capability dispatched")
			}
		})
	}
}

func TestGoogleControlDeletePermissionInstalled(t *testing.T) {
	path := os.Getenv("CTRLDB_TEST_CONTROL_DELETE_TARGET")
	if path == "" {
		t.Skip("explicit read-only object permission target not configured")
	}
	raw, err := os.ReadFile(path)
	var target sdkControlDeletePermissionTarget
	if err != nil || len(raw) > 4096 || decodeProviderJSON(raw, &target, false) != nil || !target.valid() {
		t.Fatal("invalid explicit permission target")
	}
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Fatal("explicit ADC required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, err := newGoogleIdentityReader(filename).controlDeletePermission(ctx, target)
	if err != nil {
		t.Fatal("live exact-object permission read failed", err)
	}
	if _, err = parseControlDeletePermission(result, target); err != nil {
		t.Fatal("live permission envelope invalid")
	}
	t.Log("exact lock-object permission granted for verified actor/project; no object read, write or deletion")
}
