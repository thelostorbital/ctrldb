// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func rotationHealthPolicyFixture(target string) hostoperation.ApplicationRotationLifecycle {
	return hostoperation.ApplicationRotationLifecycle{RestartMode: "manual", WaitForRestartSeconds: 30, RetirementMode: "lock-now", HealthTimeoutSeconds: 1, HealthChecks: []hostoperation.ApplicationRotationHealthCheck{{Name: "application", URL: target, Expect: http.StatusOK}}}
}

func TestApplicationRotationHealthHTTPSBoundary(t *testing.T) {
	for _, fault := range []string{"none", "two-success", "second-fails", "first-fails", "large-headers", "untrusted", "redirect", "status", "deadline", "cancel", "before-custody", "lost-custody", "clock-rollback", "streaming-body", "invalid-policy"} {
		t.Run(fault, func(t *testing.T) {
			var requests, proxyRequests atomic.Int32
			var changed atomic.Bool
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if fault == "deadline" {
				var end context.CancelFunc
				ctx, end = context.WithTimeout(ctx, 40*time.Millisecond)
				defer end()
			}
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				proxyRequests.Add(1)
				w.WriteHeader(http.StatusBadGateway)
			}))
			defer proxy.Close()
			t.Setenv("HTTPS_PROXY", proxy.URL)
			t.Setenv("HTTP_PROXY", proxy.URL)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method != http.MethodGet || (r.URL.Path != "/health" && r.URL.Path != "/second") || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Proxy-Authorization") != "" || r.URL.RawQuery != "" {
					t.Error("health request changed target or carried credentials")
				}
				changed.Store(true)
				w.Header().Set("Set-Cookie", "credential=must-not-retain")
				switch fault {
				case "first-fails":
					w.WriteHeader(http.StatusServiceUnavailable)
				case "second-fails":
					if r.URL.Path == "/second" {
						w.WriteHeader(http.StatusServiceUnavailable)
					}
				case "large-headers":
					w.Header().Set("X-Large", strings.Repeat("x", 128<<10))
				case "redirect":
					w.Header().Set("Location", "/redirected")
					w.WriteHeader(http.StatusTemporaryRedirect)
				case "status":
					w.WriteHeader(http.StatusServiceUnavailable)
				case "deadline":
					<-r.Context().Done()
					return
				case "cancel":
					cancel()
				case "streaming-body":
					w.WriteHeader(http.StatusOK)
					w.(http.Flusher).Flush()
					<-r.Context().Done()
					return
				}
				_, _ = w.Write([]byte("credential=must-not-retain"))
			}))
			defer server.Close()
			client := applicationRotationHealthHTTP(time.Second)
			defer client.CloseIdleConnections()
			transport := client.Transport.(*http.Transport)
			if transport.Proxy != nil || !transport.DisableKeepAlives || client.Jar != nil || transport.TLSClientConfig.InsecureSkipVerify {
				t.Fatal("unsafe production HTTP defaults")
			}
			if fault != "untrusted" {
				transport.TLSClientConfig.RootCAs = server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
			}
			policy := rotationHealthPolicyFixture(server.URL + "/health")
			if fault == "two-success" || fault == "second-fails" || fault == "first-fails" {
				policy.HealthChecks = append(policy.HealthChecks, hostoperation.ApplicationRotationHealthCheck{Name: "second", URL: server.URL + "/second", Expect: 200})
			}
			if fault == "invalid-policy" {
				policy.HealthChecks[0].URL += "?credential=must-not-retain"
			}
			started := time.Now().UTC()
			clock := func() time.Time {
				if fault == "clock-rollback" && changed.Load() {
					return started.Add(-time.Second)
				}
				return time.Now().UTC()
			}
			current := func() bool { return fault != "before-custody" && (fault != "lost-custody" || !changed.Load()) }
			got, err := collectApplicationRotationHealth(ctx, policy, client, clock, current)
			want := fault == "none" || fault == "streaming-body" || fault == "two-success"
			if (err == nil) != want || !want && got != nil {
				t.Fatal("unexpected health result", err)
			}
			if proxyRequests.Load() != 0 {
				t.Fatal("environment proxy used")
			}
			expected := int32(1)
			if fault == "two-success" || fault == "second-fails" {
				expected = 2
			}
			if fault == "untrusted" || fault == "before-custody" || fault == "invalid-policy" {
				expected = 0
			}
			if requests.Load() != expected {
				t.Fatal("unexpected request or redirect", requests.Load())
			}
			if err != nil && err.Error() != errApplicationRotationHealth.Error() {
				t.Fatal("provider details escaped sanitized error")
			}
			if want {
				raw, _ := json.Marshal(got)
				if len(got) != len(policy.HealthChecks) || got[0].Status != 200 || got[0].TargetSHA256 != backupHash([]byte(policy.HealthChecks[0].URL)) || got[0].CompletedAt.Before(got[0].StartedAt) || strings.Contains(string(raw), "must-not-retain") {
					t.Fatal("invalid or sensitive observation")
				}
			}
		})
	}
}

func TestApplicationRotationHealthRequiresRetainedCompletion(t *testing.T) {
	for _, h := range []*ApplicationRotationHost{nil, {}} {
		if result, err := h.ObserveApplicationHealth(context.Background(), nil, control.DeploymentApproval{}); err == nil || result.SHA256() != "" || len(result.JSON()) != 0 {
			t.Fatal("missing completion produced health evidence")
		}
	}
}

// Internal test seam only; production constructs its own isolated HTTP client.
type rotationHealthRoundTrip func(*http.Request) (*http.Response, error)

func (f rotationHealthRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
