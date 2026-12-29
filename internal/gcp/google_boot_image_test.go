// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestGoogleBootImagePinsAndRejectsDrift(t *testing.T) {
	for _, fault := range []string{"none", "numeric replacement", "family advance", "foreign publisher", "deprecated", "malformed", "duplicate", "unknown", "first denied", "denied", "absent", "quota", "unavailable", "oversized", "cancel", "expiry"} {
		t.Run(fault, func(t *testing.T) {
			var legacy []byte
			if fault == "none" {
				old, _, request := bootImageTestClient(t)
				pin, err := old.ObserveBootImage(context.Background(), request)
				if err != nil {
					t.Fatal(err)
				}
				legacy = pin.JSON()
			}
			c, sdk, request := bootImageTestClient(t)
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", request.Account), identityProjectFixture, 200)
			base, calls := r.base, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			at := fixedClock()
			c.clock = func() time.Time { return at }
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				selector := "family/example-family"
				if calls == 2 {
					selector = "12345"
				}
				if req.Method != http.MethodGet || req.URL.Path != "/compute/v1/projects/example-images/global/images/"+selector || req.URL.Query().Get("fields") != googleBootImageFields || len(req.URL.Query()) != 1 || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("publisher, quota, projection or ordering changed")
				}
				raw, status := bootImageFixture, 200
				if fault == "first denied" {
					status = 403
					raw = `{"error":{"message":"SYNTHETIC_SECRET_VALUE"}}`
				}
				if calls == 2 && fault == "numeric replacement" || calls == 3 && fault == "family advance" {
					raw = strings.Replace(raw, `"id":"12345"`, `"id":"12346"`, 1)
				}
				if calls == 3 {
					switch fault {
					case "foreign publisher":
						raw = strings.Replace(raw, "example-images", "foreign-images", 1)
					case "deprecated":
						raw = `{"deprecated":{"state":"DEPRECATED"},` + raw[1:]
					case "malformed":
						raw = `{`
					case "duplicate":
						raw = `{"id":"12345",` + raw[1:]
					case "unknown":
						raw = `{"unknown":true,` + raw[1:]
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
					if status != 200 {
						raw = `{"error":{"message":"SYNTHETIC_SECRET_VALUE"}}`
					}
				}
				return inheritedRoleHTTPResponse(req, raw, status), nil
			})
			c.googleIdentity = r
			c.reuseIdentities()
			pin, err := c.ObserveBootImage(ctx, request)
			if fault == "none" {
				if err != nil || !bytes.Equal(pin.JSON(), legacy) {
					t.Fatal("canonical pin differs", err)
				}
			} else if err == nil || len(pin.JSON()) != 0 || strings.Contains(err.Error(), "SYNTHETIC_SECRET_VALUE") {
				t.Fatal("unsafe pin", err)
			}
			want := 3
			if fault == "numeric replacement" {
				want = 2
			}
			if fault == "first denied" {
				want = 1
			}
			if calls != want {
				t.Fatal("image rereads/retries", calls)
			}
			if strings.Contains(strings.Join(commandLog(t, sdk), "\n"), "compute images") {
				t.Fatal("legacy fallback")
			}
		})
	}
}

func TestGoogleBootImageLegacyFreshnessWithReuse(t *testing.T) {
	c, sdk, r := bootImageTestClient(t)
	c.reuseIdentities()
	scriptResponseSequence(t, sdk, "compute_images_describe-from-family_example-family", bootImageFixture, strings.Replace(bootImageFixture, `"id":"12345"`, `"id":"12346"`, 1))
	pin, err := c.ObserveBootImage(context.Background(), r)
	if err == nil || len(pin.JSON()) != 0 || strings.Count(strings.Join(commandLog(t, sdk), "\n"), "compute images describe-from-family") != 2 {
		t.Fatal("family advance concealed by reuse", err)
	}
}

func TestGoogleBootImageAdmissionAndDeadline(t *testing.T) {
	for _, fault := range []string{"deadline", "canceled", "identity", "project number", "publisher", "selector", "kind", "timeout"} {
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
			publisher, selector, kind := "example-images", "example-family", googleBootImageFamily
			switch fault {
			case "project number":
				common.projectNumber = "987654321"
			case "publisher":
				publisher = "../foreign"
			case "selector":
				selector = "../foreign"
			case "kind":
				kind = googleBootImageKind(255)
			case "timeout":
				c.commandTimeout = readTimeout + time.Second
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			raw, err := c.readBootImage(ctx, common, publisher, selector, kind)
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

func TestGoogleBootImageTransportRejectsBroaderAccess(t *testing.T) {
	target := googleBootImageTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, "example-images", "12345", googleBootImageNumeric}
	for _, fault := range []string{"method", "host", "path", "query", "conditional", "body", "numeric", "kind"} {
		t.Run(fault, func(t *testing.T) {
			called := false
			tr := &googleBootImageHTTP{target: target, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { called = true; return nil, nil })}
			req, _ := http.NewRequest(http.MethodGet, "https://compute.googleapis.com"+target.path(), nil)
			switch fault {
			case "method":
				req.Method = http.MethodDelete
			case "host":
				req.URL.Host = "foreign.example"
			case "path":
				req.URL.Path += "/setLabels"
			case "query":
				req.URL.RawQuery = "fields=*"
			case "conditional":
				req.Header.Set("If-None-Match", "etag")
			case "body":
				req.Body = io.NopCloser(strings.NewReader("x"))
			case "numeric":
				tr.target.Selector = "example-name"
			case "kind":
				tr.target.Kind = googleBootImageKind(255)
			}
			if _, err := tr.RoundTrip(req); err == nil || called {
				t.Fatal("broader request dispatched")
			}
		})
	}
}

func TestGoogleBootImageInstalled(t *testing.T) {
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Skip("explicit authorized target not configured")
	}
	common := commandContext{account: os.Getenv("CTRLDB_TEST_GOOGLE_ACCOUNT"), project: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT"), projectNumber: os.Getenv("CTRLDB_TEST_GOOGLE_PROJECT_NUMBER")}
	publisher, family := os.Getenv("CTRLDB_TEST_GOOGLE_IMAGE_PROJECT"), os.Getenv("CTRLDB_TEST_GOOGLE_IMAGE_FAMILY")
	target := googleBootImageTarget{googleIdentityTarget{common.account, common.project, common.projectNumber}, publisher, family, googleBootImageFamily}
	if !target.valid() {
		t.Fatal("explicit image target required")
	}
	c := &ReadClient{googleIdentity: newGoogleIdentityReader(filename), commandTimeout: 30 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	request := BootImageRequest{Account: common.account, Project: common.project, ImageProject: publisher, Family: family, BootDiskGiB: 100}
	var prior []byte
	var id string
	for pass := 0; pass < 3; pass++ {
		kind, selector := googleBootImageFamily, family
		if pass == 1 {
			kind, selector = googleBootImageNumeric, id
		}
		raw, err := c.readBootImage(ctx, common, publisher, selector, kind)
		if err != nil {
			t.Fatal("live image read failed")
		}
		image, err := parseBootImage(raw, request, time.Now().UTC())
		if err != nil {
			t.Fatal("live image projection invalid")
		}
		canonical, err := json.Marshal(image)
		if err != nil || pass > 0 && !bytes.Equal(prior, canonical) {
			t.Fatal("live image changed")
		}
		id, prior = image.ID, canonical
	}
	t.Log("three fresh image reads, publisher scope, destination quota and numeric identity verified")
}
