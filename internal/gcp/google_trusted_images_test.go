// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGoogleTrustedImagePolicy(t *testing.T) {
	for _, fault := range []string{"none", "changed allow", "deny", "missing", "duplicate", "unknown", "null", "under", "version", "first denied", "denied", "absent", "quota", "unavailable", "oversized", "cancel", "expiry"} {
		t.Run(fault, func(t *testing.T) {
			var legacy []byte
			if fault == "none" {
				old, _ := trustedImagesClient(t)
				p, err := old.ObserveTrustedImagePolicy(context.Background(), "operator@example.invalid", "example-project", "example-images")
				if err != nil {
					t.Fatal(err)
				}
				legacy = p.JSON()
			}
			c, sdk := trustedImagesClient(t)
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", "operator@example.invalid"), identityProjectFixture, 200)
			base, calls := r.base, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			at := fixedClock()
			c.clock = func() time.Time { return at }
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if !strings.HasSuffix(req.URL.Path, ":getEffectiveOrgPolicy") {
					return base.RoundTrip(req)
				}
				calls++
				body, err := io.ReadAll(req.Body)
				if err != nil {
					t.Fatal(err)
				}
				_ = req.Body.Close()
				if req.Method != http.MethodPost || req.URL.Host != "cloudresourcemanager.googleapis.com" || req.URL.Path != "/v1/projects/example-project:getEffectiveOrgPolicy" || strings.TrimSpace(string(body)) != `{"constraint":"constraints/compute.trustedImageProjects"}` || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("unbound effective policy capability")
				}
				raw, status := trustedImagesAllow, 200
				if fault == "first denied" {
					status = 403
				}
				if calls == 2 {
					switch fault {
					case "changed allow":
						raw = strings.Replace(raw, `{"allValues":"ALLOW"}`, `{"allowedValues":["projects/example-images"]}`, 1)
					case "deny":
						raw = strings.Replace(raw, "ALLOW", "DENY", 1)
					case "missing":
						raw = `{}`
					case "duplicate":
						raw = strings.Replace(raw, `"allValues":"ALLOW"`, `"allValues":"ALLOW","allValues":"DENY"`, 1)
					case "unknown":
						raw = `{"unknown":true,` + raw[1:]
					case "null":
						raw = strings.Replace(raw, `{"allValues":"ALLOW"}`, `null`, 1)
					case "under":
						raw = strings.Replace(raw, `{"allValues":"ALLOW"}`, `{"allowedValues":["under:organizations/12345"]}`, 1)
					case "version":
						raw = `{"version":1,` + raw[1:]
					case "denied":
						status = 403
					case "absent":
						status = 404
					case "quota":
						status = 429
					case "unavailable":
						status = 503
					case "oversized":
						raw = strings.Repeat("x", int(readStdoutLimit)+1)
					case "cancel":
						cancel()
					case "expiry":
						at = at.Add(c.evidenceTTL)
					}
				}
				if status != 200 {
					raw = `{"error":{"message":"SYNTHETIC_SECRET_VALUE"}}`
				}
				return inheritedRoleHTTPResponse(req, raw, status), nil
			})
			c.googleIdentity = r
			c.reuseIdentities()
			p, err := c.ObserveTrustedImagePolicy(ctx, "operator@example.invalid", "example-project", "example-images")
			if fault == "none" {
				if err != nil || !bytes.Equal(p.JSON(), legacy) {
					t.Fatal("canonical policy changed", err)
				}
			} else if err == nil || len(p.JSON()) != 0 || strings.Contains(err.Error(), "SYNTHETIC_SECRET_VALUE") {
				t.Fatal("unsafe effective policy", err)
			}
			want := 2
			if fault == "first denied" {
				want = 1
			}
			if calls != want {
				t.Fatal("reused or retried policy", calls)
			}
			if strings.Contains(strings.Join(commandLog(t, sdk), "\n"), "resource-manager org-policies") {
				t.Fatal("legacy fallback")
			}
		})
	}
}

func TestGoogleTrustedImageLegacyFreshness(t *testing.T) {
	c, sdk := trustedImagesClient(t)
	c.reuseIdentities()
	scriptResponseSequence(t, sdk, trustedImagesCommand, trustedImagesAllow, strings.Replace(trustedImagesAllow, "ALLOW", "DENY", 1))
	p, err := c.ObserveTrustedImagePolicy(context.Background(), "operator@example.invalid", "example-project", "example-images")
	if err == nil || len(p.JSON()) != 0 || strings.Count(strings.Join(commandLog(t, sdk), "\n"), "resource-manager org-policies describe") != 2 {
		t.Fatal("cached policy concealed drift", err)
	}
}

func TestGoogleTrustedImageTransportRejectsMutations(t *testing.T) {
	target := googleTrustedImagesTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789"}}
	for _, fault := range []string{"method", "host", "set policy", "get policy", "project", "query", "duplicate query", "malformed query", "constraint", "unknown body", "duplicate body", "missing body", "conditional"} {
		t.Run(fault, func(t *testing.T) {
			called := false
			tr := &googleTrustedImagesHTTP{target: target, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { called = true; return nil, nil })}
			body := `{"constraint":"constraints/compute.trustedImageProjects"}`
			if fault == "constraint" {
				body = strings.Replace(body, "trustedImageProjects", "disableSerialPortAccess", 1)
			}
			if fault == "unknown body" {
				body = `{"policy":{},` + body[1:]
			}
			if fault == "duplicate body" {
				body = `{"constraint":"constraints/foreign",` + body[1:]
			}
			req, _ := http.NewRequest(http.MethodPost, "https://cloudresourcemanager.googleapis.com"+target.path()+"?alt=json&prettyPrint=false", strings.NewReader(body))
			switch fault {
			case "method":
				req.Method = http.MethodGet
			case "host":
				req.URL.Host = "foreign.example"
			case "set policy":
				req.URL.Path = strings.Replace(req.URL.Path, "getEffectiveOrgPolicy", "setOrgPolicy", 1)
			case "get policy":
				req.URL.Path = strings.Replace(req.URL.Path, "getEffectiveOrgPolicy", "getOrgPolicy", 1)
			case "project":
				req.URL.Path = strings.Replace(req.URL.Path, "example-project", "foreign-project", 1)
			case "query":
				req.URL.RawQuery += "&fields=*"
			case "duplicate query":
				req.URL.RawQuery += "&alt=json"
			case "malformed query":
				req.URL.RawQuery += "&ignored=;"
			case "missing body":
				req.Body = http.NoBody
			case "conditional":
				req.Header.Set("If-None-Match", "etag")
			}
			if _, err := tr.RoundTrip(req); err == nil || called {
				t.Fatal("broader capability dispatched")
			}
		})
	}
}

func TestGoogleTrustedImageAdmissionAndDeadline(t *testing.T) {
	for _, fault := range []string{"deadline", "canceled", "identity", "project number", "project", "timeout"} {
		t.Run(fault, func(t *testing.T) {
			user := identityUserFixture
			if fault == "identity" {
				user = strings.ReplaceAll(user, "operator@", "foreign@")
			}
			r, _ := identityReaderFixture(t, user, identityProjectFixture, 200)
			base, calls := r.base, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if !strings.HasSuffix(req.URL.Path, ":getEffectiveOrgPolicy") {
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
			raw, err := c.readTrustedImagePolicy(ctx, common)
			want := 0
			if fault == "deadline" {
				want = 1
			}
			if err == nil || len(raw) != 0 || calls != want {
				t.Fatal("unsafe or retried policy", err, calls)
			}
		})
	}
}

func TestGoogleTrustedImageInstalled(t *testing.T) {
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Skip("explicit authorized target not configured")
	}
	common := commandContext{account: os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), project: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), projectNumber: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT_NUMBER")}
	c := &ReadClient{googleIdentity: newGoogleIdentityReader(filename), commandTimeout: 30 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var prior []byte
	for pass := 0; pass < 2; pass++ {
		raw, err := c.readTrustedImagePolicy(ctx, common)
		if err != nil {
			t.Fatal("live effective-policy read failed")
		}
		canonical, err := parseTrustedImagePolicy(raw, "ubuntu-os-cloud")
		if err != nil || pass > 0 && !bytes.Equal(prior, canonical) {
			t.Fatal("live policy invalid or changed")
		}
		prior = canonical
	}
	t.Log("two fresh effective policy observations; canonical equality; read-only fixed-constraint RPC")
}

func TestGooglePublicBootCompositeInstalled(t *testing.T) {
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Skip("explicit authorized target not configured")
	}
	executable := os.Getenv("CTRLDB_VERIFY_SDK_PATH")
	home, err := os.UserHomeDir()
	if err != nil || executable == "" {
		t.Fatal("explicit SDK path required")
	}
	c, err := NewReadClient(ReadClientOptions{GoogleCredentialsFile: filename, GcloudPath: executable, SearchPath: filepath.Dir(executable) + string(os.PathListSeparator) + os.Getenv("PATH"), Home: home, CloudSDKConfig: filepath.Join(home, ".config", "gcloud"), Locale: "C.UTF-8", CommandTimeout: 30 * time.Second, EvidenceTTL: time.Minute, Clock: time.Now})
	if err != nil {
		t.Fatal("live reader creation failed")
	}
	request := BootImageRequest{Account: os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), Project: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), ImageProject: "ubuntu-os-cloud", Family: "ubuntu-2204-lts", BootDiskGiB: 20}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	p, err := c.ObservePublicBootSource(ctx, request)
	if err != nil || !p.FreshFor(request, time.Now().UTC()) {
		t.Fatal("native public boot-source composite failed")
	}
	t.Log("native public boot-source composite fresh: family/numeric/family, two effective-policy reads, final numeric bracket")
}
