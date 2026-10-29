// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func googleBootFixture(t *testing.T) (*ReadClient, string) {
	t.Helper()
	c, sdk := projectBootClient(t)
	scriptResponseSequence(t, sdk, "compute_project-zonal-metadata_describe", zonalKeysFixture, zonalCountFixture, zonalKeysFixture, zonalCountFixture)
	return c, sdk
}
func observeGoogleBootTest(c *ReadClient, ctx context.Context, combined bool) (any, string, error) {
	if combined {
		v, e := c.ObserveBootMetadata(ctx, "operator@example.invalid", "example-project", "us-central1-a")
		return v, v.SHA256(), e
	}
	v, e := c.ObserveProjectBootMetadata(ctx, "operator@example.invalid", "example-project")
	return v, v.SHA256(), e
}

func TestGoogleProjectBootMetadata(t *testing.T) {
	for _, combined := range []bool{false, true} {
		t.Run(map[bool]string{false: "project", true: "combined"}[combined], func(t *testing.T) {
			for _, fault := range []string{"none", "fingerprint", "compute id", "name", "key", "value", "unknown", "duplicate", "malformed", "null items", "first denied", "denied", "absent", "quota", "unavailable", "oversized", "cancel", "expiry"} {
				t.Run(fault, func(t *testing.T) {
					var legacy any
					if fault == "none" {
						old, _ := googleBootFixture(t)
						var err error
						legacy, _, err = observeGoogleBootTest(old, context.Background(), combined)
						if err != nil {
							t.Fatal(err)
						}
					}
					c, sdk := googleBootFixture(t)
					r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", "operator@example.invalid"), identityProjectFixture, 200)
					base, calls, zonalCalls := r.base, 0, 0
					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()
					at := fixedClock()
					c.clock = func() time.Time { return at }
					r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
						if req.URL.Host != "compute.googleapis.com" {
							return base.RoundTrip(req)
						}
						if strings.HasSuffix(req.URL.Path, "/instanceSettings") {
							zonalCalls++
							if calls != (zonalCalls+1)/2 {
								t.Fatal("zonal/project ordering")
							}
							return inheritedRoleHTTPResponse(req, googleZonalBootFixture, 200), nil
						}
						calls++
						if req.Method != http.MethodGet || req.URL.Path != "/compute/v1/projects/example-project" || req.URL.Query().Get("fields") != "id,name,commonInstanceMetadata(fingerprint,items(key))" || len(req.URL.Query()) != 1 || req.Header.Get("X-Goog-User-Project") != "example-project" {
							t.Fatal("project keys-only capability")
						}
						if combined && zonalCalls != (calls-1)*2 {
							t.Fatal("project/zonal ordering")
						}
						body, status := projectBootFixture, 200
						if calls == 1 && fault == "first denied" {
							body, status = `{"error":{"message":"SYNTHETIC_SECRET_VALUE"}}`, 403
						}
						if calls == 2 {
							switch fault {
							case "fingerprint":
								body = strings.Replace(body, "YWJjZA==", "YWJjZQ==", 1)
							case "compute id":
								body = strings.Replace(body, "987654321", "987654322", 1)
							case "name":
								body = strings.Replace(body, "example-project", "foreign-project", 1)
							case "key":
								body = strings.Replace(body, "ssh-keys", "startup-script", 1)
							case "value":
								body = strings.Replace(body, `"key":"ssh-keys"`, `"key":"ssh-keys","value":"SYNTHETIC_SECRET_VALUE"`, 1)
							case "unknown":
								body = `{"extra":true,` + body[1:]
							case "duplicate":
								body = `{"id":"987654321",` + body[1:]
							case "malformed":
								body = `{`
							case "null items":
								body = strings.Replace(body, `[{"key":"ssh-keys"}]`, `null`, 1)
							case "denied":
								body, status = `{"error":{"message":"SYNTHETIC_SECRET_VALUE"}}`, 403
							case "absent":
								body, status = `{"error":{"message":"SYNTHETIC_SECRET_VALUE"}}`, 404
							case "quota":
								body, status = `{"error":{"message":"SYNTHETIC_SECRET_VALUE"}}`, 429
							case "unavailable":
								body, status = `{"error":{"message":"SYNTHETIC_SECRET_VALUE"}}`, 503
							case "oversized":
								body = strings.Repeat("x", int(readStdoutLimit)+1)
							case "cancel":
								cancel()
							case "expiry":
								at = at.Add(bootMetadataEvidenceLifetime)
							}
						}
						return inheritedRoleHTTPResponse(req, body, status), nil
					})
					c.googleIdentity = r
					c.reuseIdentities()
					got, digest, err := observeGoogleBootTest(c, ctx, combined)
					if fault == "none" {
						if err != nil || digest == "" || !reflect.DeepEqual(got, legacy) {
							t.Fatal("canonical evidence changed", err)
						}
					} else if err == nil || digest != "" || strings.Contains(err.Error(), "SYNTHETIC_SECRET_VALUE") {
						t.Fatal("unsafe metadata evidence", err)
					}
					want := 2
					if fault == "first denied" {
						want = 1
					}
					if calls != want {
						t.Fatal("retry/freshness", calls)
					}
					log := strings.Join(commandLog(t, sdk), "\n")
					if strings.Contains(log, "compute project-info") {
						t.Fatal("legacy fallback")
					}
					if combined && fault == "none" && zonalCalls != 4 {
						t.Fatal("zonal observations reused")
					}
					if combined && fault == "first denied" && zonalCalls != 0 {
						t.Fatal("failed project read allowed zonal access")
					}
				})
			}
		})
	}
}

func TestGoogleBootMetadataFreshnessWithReuse(t *testing.T) {
	for _, native := range []bool{false, true} {
		for _, scope := range []string{"project", "zone"} {
			t.Run(map[bool]string{false: "legacy", true: "google"}[native]+"/"+scope, func(t *testing.T) {
				c, sdk := googleBootFixture(t)
				second := projectBootFixture
				if scope == "project" {
					second = strings.Replace(second, "YWJjZA==", "YWJjZQ==", 1)
				}
				scriptResponseSequence(t, sdk, "compute_project-info_describe", projectBootFixture, second)
				if scope == "zone" {
					scriptResponseSequence(t, sdk, "compute_project-zonal-metadata_describe", zonalKeysFixture, zonalCountFixture, strings.Replace(zonalKeysFixture, "YWJjZA==", "YWJjZQ==", 1), strings.Replace(zonalCountFixture, "YWJjZA==", "YWJjZQ==", 1))
				}
				calls, zonalCalls := 0, 0
				if native {
					r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", "operator@example.invalid"), identityProjectFixture, 200)
					base := r.base
					r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
						if req.URL.Host != "compute.googleapis.com" {
							return base.RoundTrip(req)
						}
						if strings.HasSuffix(req.URL.Path, "/instanceSettings") {
							zonalCalls++
							body := googleZonalBootFixture
							if scope == "zone" && zonalCalls >= 3 {
								body = strings.Replace(body, "YWJjZA==", "YWJjZQ==", 1)
							}
							return inheritedRoleHTTPResponse(req, body, 200), nil
						}
						calls++
						body := projectBootFixture
						if calls == 2 {
							body = second
						}
						return inheritedRoleHTTPResponse(req, body, 200), nil
					})
					c.googleIdentity = r
				}
				c.reuseIdentities()
				_, digest, err := observeGoogleBootTest(c, context.Background(), true)
				log := strings.Join(commandLog(t, sdk), "\n")
				if !native {
					calls = strings.Count(log, "compute project-info describe")
					zonalCalls = strings.Count(log, "compute project-zonal-metadata describe")
				}
				if err == nil || digest != "" || calls != 2 || zonalCalls != 4 {
					t.Fatal("reuse concealed drift", err, calls)
				}
			})
		}
	}
}

func TestGoogleProjectBootAdmissionAndDeadline(t *testing.T) {
	for _, fault := range []string{"deadline", "canceled", "identity", "project number", "project", "timeout"} {
		t.Run(fault, func(t *testing.T) {
			user := identityUserFixture
			if fault == "identity" {
				user = strings.ReplaceAll(user, "operator@", "foreign@")
			}
			r, _ := identityReaderFixture(t, user, identityProjectFixture, 200)
			base, calls := r.base, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				<-req.Context().Done()
				return nil, req.Context().Err()
			})
			c := &ReadClient{googleIdentity: r, commandTimeout: 100 * time.Millisecond}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			switch fault {
			case "project number":
				common.projectNumber = "987654321"
			case "project":
				common.project = "../foreign"
			case "timeout":
				c.commandTimeout = readTimeout + time.Second
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			raw, err := c.readProjectBootMetadata(ctx, common)
			want := 0
			if fault == "deadline" {
				want = 1
			}
			if err == nil || len(raw) != 0 || calls != want {
				t.Fatal("unsafe or retried metadata read", err, calls)
			}
		})
	}
}

func TestGoogleProjectBootTransportRejectsBroaderAccess(t *testing.T) {
	target := googleProjectBootTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789"}}
	for _, fault := range []string{"method", "host", "path", "values", "conditional", "body", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			called := false
			tr := &googleProjectBootHTTP{target: target, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { called = true; return nil, nil })}
			req, err := http.NewRequest(http.MethodGet, "https://compute.googleapis.com"+target.path(), nil)
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "method":
				req.Method = http.MethodPost
			case "host":
				req.URL.Host = "foreign.example"
			case "path":
				req.URL.Path += "/setCommonInstanceMetadata"
			case "values":
				req.URL.RawQuery = "fields=commonInstanceMetadata"
			case "conditional":
				req.Header.Set("If-None-Match", "etag")
			case "body":
				req.Body = io.NopCloser(strings.NewReader("x"))
			case "canceled":
				ctx, cancel := context.WithCancel(req.Context())
				cancel()
				req = req.WithContext(ctx)
			}
			if _, err = tr.RoundTrip(req); err == nil || called {
				t.Fatal("broader metadata request dispatched")
			}
		})
	}
}

func TestGoogleProjectBootInstalled(t *testing.T) {
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Skip("explicit authorized compatibility target not configured")
	}
	target := googleIdentityTarget{Account: os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), Project: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), ProjectNumber: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT_NUMBER")}
	if !(googleProjectBootTarget{target}).valid() {
		t.Fatal("explicit live identity required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	c := &ReadClient{googleIdentity: newGoogleIdentityReader(filename), commandTimeout: 30 * time.Second}
	common := commandContext{account: target.Account, project: target.Project, projectNumber: target.ProjectNumber}
	var previous []byte
	var wire projectBootWire
	for pass := 0; pass < 2; pass++ {
		raw, err := c.readProjectBootMetadata(ctx, common)
		if err != nil {
			t.Fatal("official project metadata compatibility read failed")
		}
		canonical, err := parseProjectBootMetadata(raw, target.Project)
		if err != nil || pass > 0 && !bytes.Equal(previous, canonical) {
			t.Fatal("project metadata projection invalid or changed")
		}
		previous = canonical
		if json.Unmarshal(raw, &wire) != nil {
			t.Fatal("metadata shape")
		}
	}
	if output := os.Getenv("CTRLDB_GOOGLE_PROJECT_BOOT_EVIDENCE"); output != "" {
		digest := sha256.Sum256(previous)
		body, err := json.MarshalIndent(map[string]any{"At": time.Now().UTC(), "Reads": 2, "KeysOnly": true, "RepeatedCanonicalEqual": true, "SHA256": hex.EncodeToString(digest[:]), "KeyCount": len(wire.Metadata.Items), "ComputeIDDistinctFromProjectNumber": wire.ID != target.ProjectNumber}, "", "  ")
		if err != nil {
			t.Fatal("evidence encoding")
		}
		f, err := os.OpenFile(output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal("evidence already exists or unavailable")
		}
		_, err = f.Write(body)
		if err == nil {
			err = f.Sync()
		}
		ce := f.Close()
		if err != nil || ce != nil {
			t.Fatal("evidence persistence")
		}
	}
}
