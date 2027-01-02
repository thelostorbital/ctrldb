// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

const googleZonalBootFixture = `{"fingerprint":"YWJjZA==","zone":"https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a","metadata":{"items":{"ssh-keys":"SYNTHETIC_SECRET_VALUE","enable-oslogin":"true"}}}`
const googleZonalBootEmpty = `{"fingerprint":"YWJjZA==","zone":"https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a"}`

func TestGoogleZonalBootProjectionMatchesSDK(t *testing.T) {
	for _, tc := range []struct{ name, raw, keys, count string }{
		{"populated", googleZonalBootFixture, zonalKeysFixture, zonalCountFixture},
		{"absent", googleZonalBootEmpty, googleZonalBootEmpty, googleZonalBootEmpty},
		{"null metadata", googleZonalBootEmpty[:len(googleZonalBootEmpty)-1] + `,"metadata":null}`, googleZonalBootEmpty, googleZonalBootEmpty},
		{"empty metadata", googleZonalBootEmpty[:len(googleZonalBootEmpty)-1] + `,"metadata":{}}`, googleZonalBootEmpty[:len(googleZonalBootEmpty)-1] + `,"metadata":{}}`, googleZonalBootEmpty[:len(googleZonalBootEmpty)-1] + `,"metadata":{}}`},
		{"empty items", googleZonalBootEmpty[:len(googleZonalBootEmpty)-1] + `,"metadata":{"items":{}}}`, strings.Replace(zonalKeysFixture, "enable-oslogin,ssh-keys", "", 1), strings.Replace(zonalCountFixture, `"items":2`, `"items":0`, 1)},
		{"null items", googleZonalBootEmpty[:len(googleZonalBootEmpty)-1] + `,"metadata":{"items":null}}`, googleZonalBootEmpty[:len(googleZonalBootEmpty)-1] + `,"metadata":{}}`, googleZonalBootEmpty[:len(googleZonalBootEmpty)-1] + `,"metadata":{}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for kind, want := range map[googleZonalBootKind]string{googleZonalBootKeys: tc.keys, googleZonalBootCount: tc.count} {
				raw, err := projectGoogleZonalBoot([]byte(tc.raw), kind)
				var got, expected any
				if err != nil || json.Unmarshal(raw, &got) != nil || json.Unmarshal([]byte(want), &expected) != nil || !reflect.DeepEqual(got, expected) || bytes.Contains(raw, []byte("SYNTHETIC_SECRET_VALUE")) {
					t.Fatal("SDK projection differs", err)
				}
			}
		})
	}
	// The SDK decodes and re-encodes the fingerprint; it wraps long base64 lines.
	encoded := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("x"), 60))
	raw, err := projectGoogleZonalBoot([]byte(strings.Replace(googleZonalBootEmpty, "YWJjZA==", encoded, 1)), googleZonalBootKeys)
	var w zonalBootWire
	if err != nil || json.Unmarshal(raw, &w) != nil || w.Fingerprint != encoded[:76]+"\n"+encoded[76:] {
		t.Fatal("SDK fingerprint wrapping changed")
	}
	if _, err = parseZonalBootMetadata(raw, raw, "example-project", "us-central1-a"); err == nil {
		t.Fatal("wrapped fingerprint unexpectedly admitted")
	}
	for _, bad := range []string{`{`, googleZonalBootFixture + `{}`, strings.Replace(googleZonalBootFixture, `"ssh-keys":"SYNTHETIC_SECRET_VALUE"`, `"ssh-keys":"a","ssh-keys":"b"`, 1), strings.Replace(googleZonalBootFixture, `"items":{`, `"items":null,"items":{`, 1), strings.Replace(googleZonalBootFixture, `"SYNTHETIC_SECRET_VALUE"`, `123`, 1), strings.Replace(googleZonalBootFixture, `"fingerprint":"YWJjZA=="`, `"fingerprint":null`, 1), strings.Replace(googleZonalBootFixture, `"YWJjZA=="`, `"not-base64!"`, 1)} {
		if raw, err := projectGoogleZonalBoot([]byte(bad), googleZonalBootKeys); err == nil || len(raw) != 0 {
			t.Fatal("ambiguous projection accepted")
		}
	}
}

func TestGoogleZonalBootMetadata(t *testing.T) {
	for _, fault := range []string{"none", "empty", "absent metadata", "new zone", "fingerprint", "zone", "unknown key", "comma key", "malformed", "duplicate", "unknown field", "bad value", "first denied", "denied", "absent", "quota", "unavailable", "oversized", "cancel", "expiry"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk := googleBootFixture(t)
			body := googleZonalBootFixture
			keys, count := zonalKeysFixture, zonalCountFixture
			if fault == "empty" {
				body = googleZonalBootEmpty[:len(googleZonalBootEmpty)-1] + `,"metadata":{"items":{}}}`
				keys = strings.Replace(keys, "enable-oslogin,ssh-keys", "", 1)
				count = strings.Replace(count, `"items":2`, `"items":0`, 1)
			}
			if fault == "absent metadata" {
				body = googleZonalBootEmpty
				keys, count = googleZonalBootEmpty, googleZonalBootEmpty
			}
			if fault == "new zone" {
				// Google's answer for a zone whose settings were never written, with
				// a fingerprint that needs the URL-safe alphabet.
				body = `{"fingerprint":"_If9oPbmZzM=","zone":"us-central1-a"}`
				keys = `{"fingerprint":"/If9oPbmZzM=","zone":"us-central1-a"}`
				count = keys
			}
			success := fault == "new zone" || fault == "none" || fault == "empty" || fault == "absent metadata"
			var legacy any
			if success {
				old, oldSDK := googleBootFixture(t)
				scriptResponseSequence(t, oldSDK, "compute_project-zonal-metadata_describe", keys, count, keys, count)
				var err error
				legacy, _, err = observeGoogleBootTest(old, context.Background(), true)
				if err != nil {
					t.Fatal(err)
				}
			}
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", "operator@example.invalid"), identityProjectFixture, 200)
			base := r.base
			projects, zones := 0, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			at := fixedClock()
			c.clock = func() time.Time { return at }
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if req.Method != http.MethodGet || req.Header.Get("X-Goog-User-Project") != "example-project" || req.Body != nil && req.Body != http.NoBody {
					t.Fatal("read-only capability")
				}
				if req.URL.Path == "/compute/v1/projects/example-project" {
					projects++
					if zones != (projects-1)*2 {
						t.Fatal("project bracket ordering")
					}
					return inheritedRoleHTTPResponse(req, projectBootFixture, 200), nil
				}
				zones++
				if req.URL.Path != "/compute/v1/projects/example-project/zones/us-central1-a/instanceSettings" || req.URL.Query().Get("fields") != "fingerprint,zone,metadata(items)" || len(req.URL.Query()) != 1 || projects != (zones+1)/2 {
					t.Fatal("zonal scope/projection/order")
				}
				response, status := body, 200
				if zones == 1 && fault == "first denied" {
					response, status = `{"error":{"message":"SYNTHETIC_SECRET_VALUE"}}`, 403
				}
				if zones == 4 || zones == 3 && (fault == "unknown key" || fault == "comma key") {
					switch fault {
					case "fingerprint":
						response = strings.Replace(response, "YWJjZA==", "YWJjZQ==", 1)
					case "zone":
						response = strings.Replace(response, "us-central1-a", "us-central1-b", 1)
					case "unknown key":
						response = strings.Replace(response, "ssh-keys", "startup-script", 1)
					case "comma key":
						response = strings.Replace(response, "ssh-keys", "ssh-keys,other", 1)
					case "malformed":
						response = `{`
					case "duplicate":
						response = `{"fingerprint":"YWJjZA==",` + response[1:]
					case "unknown field":
						response = `{"unexpected":true,` + response[1:]
					case "bad value":
						response = strings.Replace(response, `"SYNTHETIC_SECRET_VALUE"`, `123`, 1)
					case "denied":
						response, status = `{"error":{"message":"SYNTHETIC_SECRET_VALUE"}}`, 403
					case "absent":
						response, status = `{"error":{"message":"SYNTHETIC_SECRET_VALUE"}}`, 404
					case "quota":
						response, status = `{"error":{"message":"SYNTHETIC_SECRET_VALUE"}}`, 429
					case "unavailable":
						response, status = `{"error":{"message":"SYNTHETIC_SECRET_VALUE"}}`, 503
					case "oversized":
						response = strings.Repeat("x", int(readStdoutLimit)+1)
					case "cancel":
						cancel()
					case "expiry":
						at = at.Add(bootMetadataEvidenceLifetime)
					}
				}
				return inheritedRoleHTTPResponse(req, response, status), nil
			})
			c.googleIdentity = r
			c.reuseIdentities()
			got, digest, err := observeGoogleBootTest(c, ctx, true)
			if success {
				if err != nil || !reflect.DeepEqual(got, legacy) {
					t.Fatal("canonical evidence changed", err)
				}
			} else if err == nil || digest != "" || strings.Contains(err.Error(), "SYNTHETIC_SECRET_VALUE") {
				t.Fatal("unsafe metadata evidence", err)
			}
			wantProjects, wantZones := 2, 4
			if fault == "first denied" {
				wantProjects, wantZones = 1, 1
			}
			if projects != wantProjects || zones != wantZones {
				t.Fatal("fresh reads/retry count", projects, zones)
			}
			if strings.Contains(strings.Join(commandLog(t, sdk), "\n"), "compute project") {
				t.Fatal("legacy fallback")
			}
		})
	}
}

func TestGoogleZonalBootTransportRedactsResponse(t *testing.T) {
	target := googleZonalBootTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, "us-central1-a"}
	for _, status := range []int{200, 403} {
		tr := &googleZonalBootHTTP{target: target, kind: googleZonalBootKeys, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			return inheritedRoleHTTPResponse(req, googleZonalBootFixture, status), nil
		})}
		req, _ := http.NewRequest(http.MethodGet, "https://compute.googleapis.com"+target.path(), nil)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || string(raw) != "{}" || bytes.Contains(tr.raw, []byte("SYNTHETIC_SECRET_VALUE")) || tr.success != (status == 200) {
			t.Fatal("provider values escaped transport")
		}
	}
	for _, fault := range []string{"method", "host", "path", "query", "conditional", "body", "kind"} {
		t.Run(fault, func(t *testing.T) {
			called := false
			tr := &googleZonalBootHTTP{target: target, kind: googleZonalBootKeys, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { called = true; return nil, nil })}
			req, _ := http.NewRequest(http.MethodGet, "https://compute.googleapis.com"+target.path(), nil)
			switch fault {
			case "method":
				req.Method = http.MethodPatch
			case "host":
				req.URL.Host = "foreign.example"
			case "path":
				req.URL.Path += "/other"
			case "query":
				req.URL.RawQuery = "fields=metadata"
			case "conditional":
				req.Header.Set("If-None-Match", "etag")
			case "body":
				req.Body = io.NopCloser(strings.NewReader("x"))
			case "kind":
				tr.kind = googleZonalBootKind(255)
			}
			if _, err := tr.RoundTrip(req); err == nil || called {
				t.Fatal("unapproved capability dispatched")
			}
		})
	}
}

func TestGoogleZonalBootAdmissionAndDeadline(t *testing.T) {
	for _, fault := range []string{"deadline", "canceled", "identity", "project number", "zone", "kind"} {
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
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789", zone: "us-central1-a"}
			kind := googleZonalBootKeys
			switch fault {
			case "project number":
				common.projectNumber = "987654321"
			case "zone":
				common.zone = "../other"
			case "kind":
				kind = googleZonalBootKind(255)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			raw, err := c.readZonalBootMetadata(ctx, common, kind)
			want := 0
			if fault == "deadline" {
				want = 1
			}
			if err == nil || len(raw) != 0 || calls != want {
				t.Fatal("unsafe or retried read", err, calls)
			}
		})
	}
}

func TestGoogleZonalBootInstalled(t *testing.T) {
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Skip("explicit authorized compatibility target not configured")
	}
	target := googleIdentityTarget{Account: os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), Project: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), ProjectNumber: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT_NUMBER")}
	zone := os.Getenv("CTRLDB_TEST_GOOGLE_ZONE")
	if !(googleZonalBootTarget{target, zone}).valid() {
		t.Fatal("explicit target required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	c := &ReadClient{googleIdentity: newGoogleIdentityReader(filename), commandTimeout: 30 * time.Second}
	common := commandContext{account: target.Account, project: target.Project, projectNumber: target.ProjectNumber, zone: zone}
	var previous []byte
	for pass := 0; pass < 2; pass++ {
		keys, e := c.readZonalBootMetadata(ctx, common, googleZonalBootKeys)
		if e != nil {
			t.Fatal("live zonal keys failed")
		}
		count, e := c.readZonalBootMetadata(ctx, common, googleZonalBootCount)
		if e != nil {
			t.Fatal("live zonal count failed")
		}
		canonical, e := parseZonalBootMetadata(keys, count, target.Project, zone)
		if e != nil || pass > 0 && !bytes.Equal(previous, canonical) {
			t.Fatal("live canonical zonal metadata changed or invalid")
		}
		previous = canonical
	}
	t.Log("four scoped zonal reads; canonical equality; no values returned to caller")
}
