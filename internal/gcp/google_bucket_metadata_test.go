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

func TestGoogleBucketMetadataPairedObservation(t *testing.T) {
	for _, class := range []string{BackupHome, BackupDR} {
		for _, fault := range []string{"none", "replacement", "settings drift", "wrong project", "wrong name", "missing generation", "alias", "duplicate", "unknown", "null", "trailing", "oversize", "forbidden", "absent", "quota", "unavailable", "canceled", "expired", "identity"} {
			t.Run(class+"/"+fault, func(t *testing.T) {
				request, original, wire := backupBucketFixture(t, class)
				request.ProjectNumber = "123456789"
				wire["projectNumber"] = request.ProjectNumber
				now := time.Date(2026, 9, 18, 0, 1, 0, 0, time.UTC)
				first := backupBucketJSON(t, wire)
				want, err := compareBackupBucket(first, request, original, now)
				if err != nil {
					t.Fatal(err)
				}
				user := identityUserFixture
				if fault == "identity" {
					user = `{"email":"other@example.com","verified_email":true}`
				}
				r, _ := identityReaderFixture(t, user, identityProjectFixture, 200)
				c, _, sdk := googleSnapshotClientFixture(t, r)
				c.clock = func() time.Time { return now }
				c.reuseIdentities()
				base := r.base
				calls := 0
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.Host != "storage.googleapis.com" {
						return base.RoundTrip(req)
					}
					calls++
					if calls > 2 {
						t.Fatal("unexpected replay")
					}
					if req.Method != "GET" || req.URL.EscapedPath() != "/storage/v1/b/"+original.Identity.Name || req.URL.Query().Get("fields") != bucketMetadataFields() || len(req.URL.Query()) != 3 || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != request.Configuration.Project() {
						t.Fatal("wrong scoped request")
					}
					raw := string(first)
					status := 200
					switch fault {
					case "replacement":
						if calls == 2 {
							raw = strings.Replace(raw, `"generation":"1234567890123456"`, `"generation":"1234567890123457"`, 1)
						}
					case "settings drift":
						if calls == 2 {
							raw = strings.Replace(raw, `"metageneration":"3"`, `"metageneration":"4"`, 1)
						}
					case "wrong project":
						raw = strings.Replace(raw, `"projectNumber":"123456789"`, `"projectNumber":"987654321"`, 1)
					case "wrong name":
						raw = strings.Replace(raw, original.Identity.Name, "foreign-bucket", 1)
					case "missing generation":
						raw = strings.Replace(raw, `"generation":"1234567890123456",`, "", 1)
					case "alias":
						raw = strings.Replace(raw, `"generation":`, `"Generation":`, 1)
					case "duplicate":
						raw = strings.Replace(raw, `"name":`, `"name":"other","name":`, 1)
					case "unknown":
						raw = strings.Replace(raw, `"name":`, `"futureField":true,"name":`, 1)
					case "null":
						raw = `null`
					case "trailing":
						raw += `{}`
					case "oversize":
						raw = strings.Repeat(" ", (64<<10)+1)
					case "forbidden":
						status = 403
					case "absent":
						status = 404
					case "quota":
						status = 429
					case "unavailable":
						status = 503
					case "canceled":
						cancel()
					case "expired":
						now = now.Add(time.Hour)
					}
					return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
				})
				before := len(commandLog(t, sdk))
				got, err := c.ObserveBackupBucket(ctx, "operator@example.com", request, original)
				if fault == "none" {
					if err != nil || got != want || calls != 2 {
						t.Fatal("canonical paired observation changed", err, calls)
					}
				} else if err == nil || got != (BackupBucketObservation{}) {
					t.Fatal("unsafe evidence accepted", fault)
				}
				expected := 1
				if fault == "none" || fault == "replacement" || fault == "settings drift" || fault == "expired" {
					expected = 2
				}
				if fault == "identity" {
					expected = 0
				}
				if calls != expected {
					t.Fatal("unexpected request count", calls, expected)
				}
				for _, command := range commandLog(t, sdk)[before:] {
					if strings.Contains(command, "storage buckets describe") || strings.Contains(command, " create ") || strings.Contains(command, " delete ") || strings.Contains(command, " update ") {
						t.Fatal("legacy API or mutation dispatched")
					}
				}
			})
		}
	}
}

func TestGoogleBucketMetadataHTTPS(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline", "stream deadline"} {
		t.Run(mode, func(t *testing.T) {
			_, original, wire := backupBucketFixture(t, BackupDR)
			wire["projectNumber"] = "123456789"
			raw := backupBucketJSON(t, wire)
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
				if mode == "stream deadline" {
					_, _ = io.WriteString(w, `{"name":`)
					w.(http.Flusher).Flush()
				}
				if mode == "deadline" || mode == "stream deadline" {
					<-req.Context().Done()
					return
				}
				_, _ = w.Write(raw)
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
			got, err := r.bucketMetadata(ctx, googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, original.Identity.Name)
			if (err == nil) != (mode == "success") || (err != nil && len(got) != 0) || calls.Load() != 1 {
				t.Fatal("HTTPS boundary failed", err, calls.Load())
			}
			if err == nil && string(got) != string(raw) {
				t.Fatal("raw metadata changed")
			}
		})
	}
}

func TestGoogleBucketMetadataCapability(t *testing.T) {
	for _, fault := range []string{"method", "host", "bucket", "generation", "soft deleted", "projection", "duplicate fields", "body", "cache", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			req, _ := http.NewRequest("GET", "https://storage.googleapis.com/storage/v1/b/example-bucket", nil)
			q := req.URL.Query()
			q.Set("fields", bucketMetadataFields())
			q.Set("alt", "json")
			q.Set("prettyPrint", "false")
			switch fault {
			case "method":
				req.Method = "DELETE"
			case "host":
				req.URL.Host = "foreign.invalid"
			case "bucket":
				req.URL.Path = "/storage/v1/b/other-bucket"
			case "generation":
				q.Set("generation", "123")
			case "soft deleted":
				q.Set("softDeleted", "true")
			case "projection":
				q.Set("fields", "name")
			case "duplicate fields":
				q.Add("fields", bucketMetadataFields())
			case "body":
				req.Body = io.NopCloser(strings.NewReader(`{}`))
			case "cache":
				req.Header.Set("If-None-Match", "etag")
			case "canceled":
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				req = req.WithContext(ctx)
			}
			req.URL.RawQuery = q.Encode()
			calls := 0
			transport := googleBucketMetadataHTTP{bucket: "example-bucket", base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { calls++; return nil, nil })}
			if _, err := transport.RoundTrip(req); err == nil || calls != 0 {
				t.Fatal("capability escaped", fault, calls)
			}
		})
	}
}
