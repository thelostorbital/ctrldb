// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestGoogleDeletionGuardPreservesOriginalAndRejectsDrift(t *testing.T) {
	for _, fault := range []string{"none", "replacement", "etag", "creation", "annotation", "permission", "absent", "transient", "malformed", "unknown field", "wrong project", "identity drift", "expired", "rollback", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			r, counts := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			c, _, sdk := googleSnapshotClientFixture(t, r)
			request := deletionGuardFixture(t)
			request.Account = "operator@example.com"
			base := r.base
			policyCalls := 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "iam.googleapis.com" {
					if fault == "identity drift" && req.URL.Host == "cloudresourcemanager.googleapis.com" && counts[2] == 3 {
						return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(strings.Replace(identityProjectFixture, "123456789", "987654321", 1))), Request: req}, nil
					}
					return base.RoundTrip(req)
				}
				policyCalls++
				if req.Method != "GET" || req.URL.Path != "/v2/policies/cloudresourcemanager.googleapis.com%2Fprojects%2F123456789/denypolicies/example-guard" {
					t.Fatal("wrong policy dispatch")
				}
				raw := string(request.Original)
				status := 200
				if policyCalls == 2 {
					switch fault {
					case "replacement":
						raw = strings.Replace(raw, "original-policy-uid", "replacement-policy-uid", 1)
					case "etag":
						raw = strings.Replace(raw, "YWJj", "ZGVm", 1)
					case "creation":
						raw = strings.ReplaceAll(raw, "2026-01-01", "2026-01-02")
					case "annotation":
						raw = strings.Replace(raw, `"environment":"example"`, `"environment":"changed"`, 1)
					case "permission":
						status = 403
					case "absent":
						status = 404
					case "transient":
						status = 503
					case "malformed":
						raw = `null`
					case "unknown field":
						raw = strings.TrimSuffix(raw, "}") + `,"unrecognized":true}`
					}
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
			})
			clockCalls := 0
			c.clock = func() time.Time {
				clockCalls++
				now := fixedClock()
				if clockCalls > 1 {
					if fault == "expired" {
						return now.Add(2 * time.Minute)
					}
					if fault == "rollback" {
						return now.Add(-time.Second)
					}
				}
				return now
			}
			if fault == "wrong project" {
				request.ProjectNumber = "987654321"
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			got, err := c.observeDeploymentDeletionGuard(ctx, request)
			if (err == nil) != (fault == "none") {
				t.Fatal("guard decision changed", fault, err)
			}
			if err != nil && (len(got.original) != 0 || !got.observedAt.IsZero() || !got.validUntil.IsZero()) {
				t.Fatal("partial evidence escaped")
			}
			if fault == "none" {
				expected, e := parseDeploymentDeletionGuard(request.Original, request, fixedClock())
				if e != nil || !bytes.Equal(got.original, expected) || !got.observedAt.Equal(fixedClock()) || !got.validUntil.Equal(fixedClock().Add(c.evidenceTTL)) || policyCalls != 2 || counts[1] != 4 || counts[2] != 4 {
					t.Fatal("original or identity bracket changed", policyCalls, *counts, e)
				}
			}
			if policyCalls > 2 {
				t.Fatal("failed read retried")
			}
			if (fault == "wrong project" || fault == "canceled" || fault == "expired" || fault == "rollback") && policyCalls != 0 {
				t.Fatal("rejected observation dispatched policy read")
			}
			log := strings.Join(commandLog(t, sdk), "\n")
			for _, forbidden := range []string{"iam policies get ", "sdk-identity", " create ", " update ", " delete ", " set-iam-policy "} {
				if strings.Contains(log, forbidden) {
					t.Fatal("legacy API fallback or mutation", forbidden)
				}
			}
		})
	}
}

func TestGoogleDeletionGuardExplicitReuseAndFreshReads(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	c, _, _ := googleSnapshotClientFixture(t, r)
	request := deletionGuardFixture(t)
	request.Account = "operator@example.com"
	base := r.base
	policyCalls := 0
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "iam.googleapis.com" {
			return base.RoundTrip(req)
		}
		policyCalls++
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(request.Original)), Request: req}, nil
	})
	c.reuseIdentities()
	first, err := c.observeDeploymentDeletionGuard(context.Background(), request)
	if err != nil || policyCalls != 1 {
		t.Fatal("explicit reuse changed", err, policyCalls)
	}
	second, err := c.observeDeploymentDeletionGuard(withFreshReads(context.Background()), request)
	if err != nil || policyCalls != 3 || !bytes.Equal(first.original, second.original) {
		t.Fatal("fresh reads were reused", err, policyCalls)
	}
}
