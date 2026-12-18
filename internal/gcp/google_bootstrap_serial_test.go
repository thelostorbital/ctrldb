// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestGoogleBootstrapSerial(t *testing.T) {
	for _, fault := range []string{"none", "denied", "absent", "quota", "unavailable", "malformed", "unknown", "duplicate", "missing", "numeric", "lost prefix", "wrong next", "oversized", "body failure", "changed", "cancel", "expiry"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, target, serial, instance := googleBootstrapFixture(t)
			legacy, err := c.ObserveBootstrapHostKey(context.Background(), target)
			if err != nil {
				t.Fatal(err)
			}
			before := len(commandLog(t, sdk))
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", target.Account), identityProjectFixture, 200)
			base := r.base
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			at := fixedClock()
			c.clock = func() time.Time { return at }
			vm, ports := 0, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				path := "/compute/v1/projects/example-project/zones/us-central1-a/instances/" + target.InstanceID
				if req.Method != http.MethodGet || req.Header.Get("X-Goog-User-Project") != target.Project || req.Body != nil && req.Body != http.NoBody {
					t.Fatal("request capability")
				}
				if req.URL.Path == path {
					vm++
					if vm != ports+1 {
						t.Fatal("VM bracket order")
					}
					return inheritedRoleHTTPResponse(req, instance, 200), nil
				}
				if req.URL.Path != path+"/serialPort" || req.URL.RawQuery != "fields=contents%2Cstart%2Cnext&port=4&start=0" {
					t.Fatal("serial scope/query")
				}
				ports++
				if vm != ports {
					t.Fatal("serial order")
				}
				body, status := serial, 200
				if ports == 2 {
					switch fault {
					case "denied":
						body, status = `{"error":{"message":"sensitive"}}`, 403
					case "absent":
						body, status = `{"error":{"message":"sensitive"}}`, 404
					case "quota":
						body, status = `{"error":{"message":"sensitive"}}`, 429
					case "unavailable":
						body, status = `{"error":{"message":"sensitive"}}`, 503
					case "malformed":
						body = `{`
					case "unknown":
						body = `{"foreign":true,` + body[1:]
					case "duplicate":
						body = `{"start":"0",` + body[1:]
					case "missing":
						body = `{"contents":"x","start":"0"}`
					case "numeric":
						body = `{"contents":"x","start":0,"next":1}`
					case "lost prefix":
						body = `{"contents":"x","start":"1","next":"2"}`
					case "wrong next":
						body = `{"contents":"x","start":"0","next":"2"}`
					case "oversized":
						body = strings.Repeat("x", int(readStdoutLimit)+1)
					case "body failure":
						return &http.Response{StatusCode: 200, Body: serialFailureBody{}, Header: make(http.Header), Request: req}, nil
					case "changed":
						body = strings.Replace(body, target.Nonce, strings.Repeat("b", 64), 1)
					case "cancel":
						cancel()
					case "expiry":
						at = at.Add(time.Minute)
					}
				}
				return inheritedRoleHTTPResponse(req, body, status), nil
			})
			c.googleIdentity = r
			c.reuseIdentities()
			got, err := c.ObserveBootstrapHostKey(ctx, target)
			if fault == "none" {
				if err != nil || !reflect.DeepEqual(got, legacy) {
					t.Fatal("canonical host key changed", err)
				}
			} else if err == nil || len(got.public) != 0 || got.FreshFor(target, fixedClock()) || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("unsafe serial proof", err)
			}
			wantVM := 2
			if fault == "none" || fault == "expiry" {
				wantVM = 3
			}
			if vm != wantVM || ports != 2 {
				t.Fatal("bracket/retry count", vm, ports)
			}
			if strings.Contains(strings.Join(commandLog(t, sdk)[before:], "\n"), "compute instances") {
				t.Fatal("legacy fallback")
			}
		})
	}
}

type serialFailureBody struct{}

func (serialFailureBody) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (serialFailureBody) Close() error             { return nil }

func TestGoogleBootstrapSerialTransportRejectsOtherCapabilities(t *testing.T) {
	target := googleOriginalInstanceTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789012"}, "us-central1-a", "1234567890123456789"}
	for _, fault := range []string{"method", "host", "path", "port", "start", "extra", "duplicate", "conditional", "body", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			called := false
			tr := &googleOriginalInstanceHTTP{target: target, kind: googleInstanceBootstrapSerial, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { called = true; return nil, nil })}
			req, err := http.NewRequest(http.MethodGet, "https://compute.googleapis.com"+target.path()+"/serialPort?port=4&start=0", nil)
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "method":
				req.Method = http.MethodPost
			case "host":
				req.URL.Host = "foreign.example"
			case "path":
				req.URL.Path = target.path()
			case "port":
				req.URL.RawQuery = "port=1&start=0"
			case "start":
				req.URL.RawQuery = "port=4&start=1"
			case "extra":
				req.URL.RawQuery += "&fields=contents"
			case "duplicate":
				req.URL.RawQuery += "&port=4"
			case "conditional":
				req.Header.Set("If-None-Match", "etag")
			case "body":
				req.Body = io.NopCloser(strings.NewReader("x"))
			case "cancel":
				ctx, cancel := context.WithCancel(req.Context())
				cancel()
				req = req.WithContext(ctx)
			}
			if _, err = tr.RoundTrip(req); err == nil || called {
				t.Fatal("invalid request dispatched")
			}
		})
	}
}

func TestGoogleBootstrapSerialAdmissionAndDeadline(t *testing.T) {
	for _, fault := range []string{"deadline", "canceled", "identity", "project number", "name selector", "zone", "timeout"} {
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
			id := "2001"
			switch fault {
			case "project number":
				common.projectNumber = "987654321"
			case "name selector":
				id = "example-instance"
			case "zone":
				common.zone = "../other"
			case "timeout":
				c.commandTimeout = readTimeout + time.Second
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			raw, err := c.readBootstrapSerial(ctx, common, id)
			want := 0
			if fault == "deadline" {
				want = 1
			}
			if err == nil || len(raw) != 0 || calls != want {
				t.Fatal("unsafe or retried serial observation", err, calls)
			}
		})
	}
}
