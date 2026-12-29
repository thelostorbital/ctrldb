// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestGoogleEscrowVersionsAdmissionAndIdentity(t *testing.T) {
	for _, fault := range []string{"nil client", "nil context", "zero timeout", "large timeout", "path", "canceled", "account", "project", "number"} {
		t.Run(fault, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "secretmanager.googleapis.com" {
					t.Fatal("invalid request dispatched")
				}
				return base.RoundTrip(req)
			})
			client := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			name := "ctrldb-example"
			switch fault {
			case "nil client":
				client = nil
			case "nil context":
				ctx = nil
			case "zero timeout":
				client.commandTimeout = 0
			case "large timeout":
				client.commandTimeout = readTimeout + time.Second
			case "path":
				name = "ctrldb-example/versions/1:access"
			case "canceled":
				cancel()
			case "account":
				common.account = "foreign@example.com"
			case "project":
				common.project = "foreign-project"
			case "number":
				common.projectNumber = "987654321"
			}
			if raw, err := client.readEscrowVersions(ctx, common, name); err == nil || len(raw) != 0 {
				t.Fatal("invalid admission/identity accepted")
			}
		})
	}
}

func TestGoogleEscrowVersionsReadOnlyBoundary(t *testing.T) {
	for _, fault := range []string{"host", "host header", "scheme", "payload", "policy", "method", "body", "range", "override", "conditional", "fields", "alt", "duplicate", "invalid query", "fragment", "replay"} {
		t.Run(fault, func(t *testing.T) {
			req, err := http.NewRequest("GET", "https://secretmanager.googleapis.com/v1/projects/example-project/secrets/ctrldb-example/versions?%24alt=json%3Benum-encoding%3Dint", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("X-Goog-User-Project", "example-project")
			calls := 0
			transport := &googleEscrowVersionsHTTP{target: escrowVersionsTarget(), base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				return inheritedRoleHTTPResponse(req, (`{"versions":[` + googleEscrowVersionFixture + `]}`), 200), nil
			})}
			switch fault {
			case "host":
				req.URL.Host = "foreign.invalid"
			case "host header":
				req.Host = "foreign.invalid"
			case "scheme":
				req.URL.Scheme = "http"
			case "payload":
				req.URL.Path += "/versions/1:access"
			case "policy":
				req.URL.Path += ":getIamPolicy"
			case "method":
				req.Method = "DELETE"
			case "body":
				req.Body = io.NopCloser(strings.NewReader("{}"))
			case "range":
				req.Header.Set("Range", "bytes=0-5")
			case "override":
				req.Header.Set("X-HTTP-Method-Override", "DELETE")
			case "conditional":
				req.Header.Set("If-None-Match", "etag")
			case "fields":
				req.URL.RawQuery += "&fields=name"
			case "alt":
				req.URL.RawQuery = "alt=json"
			case "duplicate":
				req.URL.RawQuery += "&%24alt=json%3Benum-encoding%3Dint"
			case "invalid query":
				req.URL.RawQuery += "&x=%zz"
			case "fragment":
				req.URL.Fragment = "foreign"
			case "replay":
				res, err := transport.RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				_ = res.Body.Close()
			}
			want := 0
			if fault == "replay" {
				want = 1
			}
			if res, err := transport.RoundTrip(req); err == nil || res != nil || calls != want {
				t.Fatal("capability or replay admitted", err, calls)
			}
		})
	}
}

func TestGoogleEscrowVersionsHTTPS(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline", "body cancellation"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				if req.Method != "GET" || req.URL.Path != "/v1/projects/example-project/secrets/ctrldb-example/versions" {
					t.Error("incorrect metadata HTTPS request")
					w.WriteHeader(400)
					return
				}
				switch mode {
				case "redirect":
					w.Header().Set("Location", "https://foreign.invalid/payload")
					w.WriteHeader(302)
				case "deadline":
					<-req.Context().Done()
				case "body cancellation":
					_, _ = io.WriteString(w, `{"name":`)
					w.(http.Flusher).Flush()
					<-req.Context().Done()
				default:
					_, _ = io.WriteString(w, (`{"versions":[` + googleEscrowVersionFixture + `]}`))
				}
			}))
			defer server.Close()
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			transport := server.Client().Transport.(*http.Transport).Clone()
			transport.TLSClientConfig.ServerName = "127.0.0.1"
			transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "secretmanager.googleapis.com" {
					return transport.RoundTrip(req)
				}
				return base.RoundTrip(req)
			})
			r.closeIdle = transport.CloseIdleConnections
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			started := time.Now()
			raw, err := r.escrowVersions(ctx, escrowVersionsTarget())
			if mode == "success" {
				if err != nil || len(raw) == 0 {
					t.Fatal("HTTPS metadata failed", err)
				}
			} else if err == nil || len(raw) != 0 {
				t.Fatal("interruption or redirect accepted")
			}
			if calls.Load() != 1 || time.Since(started) > time.Second {
				t.Fatal("retry or cancellation lost", calls.Load())
			}
		})
	}
}
