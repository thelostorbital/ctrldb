// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostlock"
)

func TestGoogleHostLockBucketPreservesDomain(t *testing.T) {
	for _, mode := range []string{"quoted", "numbers", "max-unsigned", "duplicate", "alias", "unknown", "null", "trailing", "replacement", "foreign", "created", "oversize", "limit", "denied", "missing", "transient", "encoding", "redirect", "read-error", "close-error", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			target, _, _, _, _ := automationLockFixture(t, "", nil)
			if mode == "max-unsigned" {
				target.BucketGeneration = "18446744073709551615"
			}
			row := map[string]any{"name": target.Bucket, "projectNumber": target.ProjectNumber, "generation": target.BucketGeneration, "timeCreated": target.BucketCreatedAt}
			switch mode {
			case "numbers":
				row["projectNumber"] = json.Number(target.ProjectNumber)
				row["generation"] = json.Number(target.BucketGeneration)
			case "alias":
				row["Name"] = row["name"]
				delete(row, "name")
			case "unknown":
				row["extra"] = true
			case "null":
				row["generation"] = nil
			case "replacement":
				row["generation"] = "999"
			case "foreign":
				row["projectNumber"] = "999"
			case "created":
				row["timeCreated"] = target.BucketCreatedAt.Add(time.Second)
			}
			raw, err := json.Marshal(row)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "duplicate" {
				raw = append([]byte(`{"name":"foreign",`), raw[1:]...)
			}
			if mode == "trailing" {
				raw = append(raw, []byte(` {}`)...)
			}
			if mode == "oversize" {
				raw = append(raw, []byte(strings.Repeat(" ", 16<<10))...)
			}
			if mode == "limit" {
				raw = append(raw, []byte(strings.Repeat(" ", (16<<10)-len(raw)))...)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			client := &http.Client{Transport: escrowTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Method != http.MethodGet || r.URL.Scheme != "https" || r.URL.Host != "storage.googleapis.com" || r.URL.EscapedPath() != "/storage/v1/b/"+target.Bucket || r.Body != nil || len(r.Header) != 2 || r.Header.Get("Authorization") != "Bearer synthetic-test-token-not-a-credential" || r.Header.Get("Cache-Control") != "no-cache" || len(r.URL.Query()) != 1 || r.URL.Query().Get("fields") != automationBucketFields {
					t.Fatal("changed provider request")
				}
				if _, ok := r.Context().Deadline(); !ok {
					t.Fatal("missing deadline")
				}
				status := 200
				header := http.Header{}
				switch mode {
				case "denied":
					status = 403
				case "missing":
					status = 404
				case "transient":
					status = 503
				case "encoding":
					header.Set("Content-Encoding", "gzip")
				case "redirect":
					status = 307
					header.Set("Location", "https://foreign.example.invalid")
				case "canceled":
					cancel()
				}
				body := io.NopCloser(strings.NewReader(string(raw)))
				if mode == "read-error" || mode == "close-error" {
					body = &hostBucketFaultBody{Reader: strings.NewReader(string(raw)), readFailure: mode == "read-error", closeFailure: mode == "close-error"}
				}
				return &http.Response{StatusCode: status, Header: header, Body: body}, nil
			})}
			token := escrowToken{value: "synthetic-test-token-not-a-credential", expires: time.Now().Add(time.Hour)}
			err = readAutomationBucket(ctx, client, token, "b/"+target.Bucket, target)
			valid := mode == "quoted" || mode == "numbers" || mode == "max-unsigned" || mode == "limit"
			if (err == nil) != valid || calls != 1 {
				t.Fatalf("valid=%v err=%v calls=%d", valid, err, calls)
			}
			if err != nil && err != hostlock.ErrUnavailable {
				t.Fatal("unsanitized failure")
			}
		})
	}
}

type hostBucketFaultBody struct {
	io.Reader
	readFailure, closeFailure bool
}

func (b *hostBucketFaultBody) Read(p []byte) (int, error) {
	if b.readFailure {
		return 0, errors.New("synthetic private body error")
	}
	return b.Reader.Read(p)
}
func (b *hostBucketFaultBody) Close() error {
	if b.closeFailure {
		return errors.New("synthetic private close error")
	}
	return nil
}

func TestGoogleHostLockBucketAdmission(t *testing.T) {
	for _, mode := range []string{"nil-context", "canceled", "nil-client", "nil-transport", "invalid-target", "path", "token", "expiry"} {
		t.Run(mode, func(t *testing.T) {
			target, _, _, _, _ := automationLockFixture(t, "", nil)
			ctx := context.Background()
			token := escrowToken{value: "synthetic-token", expires: time.Now().Add(time.Hour)}
			path := "b/" + target.Bucket
			calls := 0
			client := &http.Client{Transport: escrowTransport(func(*http.Request) (*http.Response, error) { calls++; return nil, errors.New("unexpected dispatch") })}
			switch mode {
			case "nil-context":
				ctx = nil
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "nil-client":
				client = nil
			case "nil-transport":
				client.Transport = nil
			case "invalid-target":
				target.BucketGeneration = "0"
			case "path":
				path = "b/foreign-control"
			case "token":
				token.value = ""
			case "expiry":
				token.expires = time.Now().Add(30 * time.Second)
			}
			raw, err := googleHostLockBucket(ctx, client, token, path, target)
			if err != hostlock.ErrUnavailable || raw != nil || calls != 0 {
				t.Fatal("admission did not fail closed")
			}
		})
	}
}

func TestGoogleHostLockBucketRequestBoundary(t *testing.T) {
	for _, mode := range []string{"method", "host", "path", "fields", "generation", "duplicate", "body", "fragment", "userinfo", "host-override", "repeat", "expiry", "canceled", "headers"} {
		t.Run(mode, func(t *testing.T) {
			q := url.Values{"alt": {"json"}, "prettyPrint": {"false"}, "fields": {automationBucketFields}}
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://storage.googleapis.com/storage/v1/b/example-control?"+q.Encode(), nil)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			tr := &googleHostLockBucketHTTP{client: &http.Client{Transport: escrowTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if len(r.Header) != 2 || r.Header.Get("Authorization") != "Bearer synthetic-token" {
					t.Fatal("header injection")
				}
				return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
			})}, path: "/storage/v1/b/example-control", token: escrowToken{value: "synthetic-token", expires: time.Now().Add(time.Hour)}}
			switch mode {
			case "method":
				req.Method = http.MethodPost
			case "host":
				req.URL.Host = "foreign.example.invalid"
			case "path":
				req.URL.Path += "/o"
			case "fields":
				req.URL.RawQuery = "fields=name"
			case "generation":
				req.URL.RawQuery += "&generation=1"
			case "duplicate":
				req.URL.RawQuery += "&alt=json"
			case "body":
				req.Body = io.NopCloser(strings.NewReader("x"))
			case "fragment":
				req.URL.Fragment = "x"
			case "userinfo":
				req.URL.User = url.User("x")
			case "host-override":
				req.Host = "foreign.example.invalid"
			case "repeat":
				tr.sent = true
			case "expiry":
				tr.token.expires = time.Now()
			case "canceled":
				ctx, cancel := context.WithCancel(req.Context())
				cancel()
				req = req.WithContext(ctx)
			case "headers":
				req.Header["authorization"] = []string{"foreign"}
				req.Header["x-goog-user-project"] = []string{"foreign"}
				req.Header.Set("Range", "bytes=0-1")
				req.Header.Set("X-HTTP-Method-Override", "DELETE")
			}
			res, err := tr.RoundTrip(req)
			if res != nil {
				_ = res.Body.Close()
			}
			if mode == "headers" {
				if err != nil || calls != 1 {
					t.Fatal("original headers not preserved")
				}
			} else if err != hostlock.ErrUnavailable || calls != 0 || tr.observed {
				t.Fatal("unsafe dispatch")
			}
		})
	}
}

func TestGoogleHostLockBucketWireCancellationAndRedirect(t *testing.T) {
	for _, fault := range []string{"headers", "body", "redirect"} {
		t.Run(fault, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Host != "storage.googleapis.com" || r.Method != "GET" {
					t.Error("wire target changed")
				}
				if fault == "redirect" {
					w.Header().Set("Location", "https://foreign.example.invalid/forbidden")
					w.WriteHeader(302)
					return
				}
				if fault == "body" {
					w.WriteHeader(200)
					w.(http.Flusher).Flush()
				}
				<-r.Context().Done()
			}))
			defer server.Close()
			client := server.Client()
			transport := client.Transport.(*http.Transport)
			// httptest's certificate covers example.com; retain certificate
			// verification while the dialer maps the fixed API host to loopback.
			transport.TLSClientConfig.ServerName = "example.com"
			transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				if address != "storage.googleapis.com:443" {
					t.Error("redirect or endpoint escaped", address)
					return nil, hostlock.ErrUnavailable
				}
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}
			defer client.CloseIdleConnections()
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			target, _, _, _, _ := automationLockFixture(t, "", nil)
			if err := readAutomationBucket(ctx, client, escrowToken{value: "synthetic-token", expires: time.Now().Add(time.Hour)}, "b/"+target.Bucket, target); err != hostlock.ErrUnavailable || calls.Load() != 1 {
				t.Fatal("cancellation/redirect did not stop one read", err, calls.Load())
			}
		})
	}
}
