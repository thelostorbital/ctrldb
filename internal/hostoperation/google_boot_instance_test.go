// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/googleapis/gax-go/v2/callctx"
)

func bootGoogleToken() escrowToken {
	return escrowToken{value: "synthetic-test-token-not-a-credential", expires: time.Now().Add(time.Hour)}
}

type bootGoogleBody struct {
	io.Reader
	closeError bool
	closed     bool
	readBytes  int
}

func (b *bootGoogleBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	b.readBytes += n
	return n, err
}

func (b *bootGoogleBody) Close() error {
	b.closed = true
	if b.closeError {
		return errors.New("synthetic body close diagnostic")
	}
	return nil
}

func TestGoogleBootInstanceRequestAndFailureBoundary(t *testing.T) {
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "/nonexistent/fictional-credentials.json")
	t.Setenv("GOOGLE_CLOUD_QUOTA_PROJECT", "foreign-project")
	for _, fault := range []string{"valid", "limit", "429", "503", "404", "transport", "read", "close", "empty", "oversize", "unknown", "duplicate", "folded", "null", "trailing", "encoding", "cancel", "pre-canceled", "empty token", "expired", "invalid target"} {
		t.Run(fault, func(t *testing.T) {
			expected := bootIdentityFixture()
			raw, err := json.Marshal(bootInstanceFixture(expected))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			token := bootGoogleToken()
			calls := 0
			var responseBody *bootGoogleBody
			client := &http.Client{Transport: escrowTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Method != "GET" || r.URL.Scheme != "https" || r.URL.Host != "compute.googleapis.com" || r.URL.Path != "/compute/v1/"+expected.zonePath()+"/instances/"+expected.InstanceName ||
					r.URL.Query().Get("fields") != bootInstanceFields || len(r.URL.Query()) != 1 || r.Body != nil || r.Header.Get("Authorization") != "Bearer "+token.value || r.Header.Get("X-Goog-User-Project") != "" {
					t.Fatal("changed boot request identity, projection, credential or quota source")
				}
				status := http.StatusOK
				header := http.Header{}
				switch fault {
				case "429":
					status = 429
				case "503":
					status = 503
				case "404":
					status = 404
				case "transport":
					return nil, errors.New("synthetic secret-looking diagnostic")
				case "empty":
					raw = nil
				case "limit":
					raw = append(raw, bytes.Repeat([]byte(" "), (32<<10)-len(raw))...)
				case "oversize":
					raw = append(raw, bytes.Repeat([]byte(" "), (33<<10)-len(raw))...)
				case "unknown":
					raw = append([]byte(`{"unrequested":1,`), raw[1:]...)
				case "duplicate":
					raw = append([]byte(`{"name":"example-node",`), raw[1:]...)
				case "folded":
					raw = bytes.Replace(raw, []byte(`"name"`), []byte(`"Name"`), 1)
				case "null":
					raw = bytes.Replace(raw, []byte(`"RUNNING"`), []byte(`null`), 1)
				case "trailing":
					raw = append(raw, []byte(`{}`)...)
				case "encoding":
					header.Set("Content-Encoding", "gzip")
				case "cancel":
					cancel()
				}
				responseBody = &bootGoogleBody{Reader: bytes.NewReader(raw), closeError: fault == "close"}
				if fault == "read" {
					responseBody.Reader = bootGoogleReadError{}
				}
				return &http.Response{StatusCode: status, Header: header, Body: responseBody}, nil
			})}
			if fault == "expired" {
				token.expires = time.Now().Add(29 * time.Second)
			}
			if fault == "pre-canceled" {
				cancel()
			}
			if fault == "empty token" {
				token.value = ""
			}
			if fault == "invalid target" {
				expected.InstanceName = "../foreign"
			}
			err = readBootInstance(ctx, client, token, expected)
			if fault == "valid" || fault == "limit" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err != errBootIdentity {
				t.Fatal("unsafe response or diagnostic escaped", err)
			}
			want := 1
			if fault == "expired" || fault == "invalid target" || fault == "pre-canceled" || fault == "empty token" {
				want = 0
			}
			if calls != want || responseBody != nil && !responseBody.closed {
				t.Fatal("retried, dispatched rejected target, or leaked body", calls, want)
			}
			if fault == "oversize" && responseBody.readBytes != (32<<10)+1 {
				t.Fatal("response read was not bounded", responseBody.readBytes)
			}
		})
	}
}

type bootGoogleReadError struct{}

func (bootGoogleReadError) Read([]byte) (int, error) {
	return 0, errors.New("synthetic read failure")
}

func TestGoogleBootInstanceRejectsChangedRequestsBeforeCredentialDispatch(t *testing.T) {
	for _, fault := range []string{"host", "method", "path", "query", "userinfo", "fragment", "host header", "authorization", "quota", "body", "repeat"} {
		t.Run(fault, func(t *testing.T) {
			expected := bootIdentityFixture()
			path := "/compute/v1/" + expected.zonePath() + "/instances/" + expected.InstanceName
			calls := 0
			transport := &googleBootInstanceHTTP{ctx: context.Background(), token: bootGoogleToken(), path: path, client: &http.Client{Transport: escrowTransport(func(*http.Request) (*http.Response, error) {
				calls++
				return nil, errors.New("unexpected")
			})}}
			req, err := http.NewRequestWithContext(context.Background(), "GET", "https://compute.googleapis.com"+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "host":
				req.URL.Host = "foreign.example.invalid"
			case "method":
				req.Method = "POST"
			case "path":
				req.URL.Path += "/foreign"
			case "query":
				req.URL.RawQuery = "fields=name"
			case "userinfo":
				req.URL, _ = req.URL.Parse("https://user@compute.googleapis.com" + path)
			case "fragment":
				req.URL.Fragment = "fragment"
			case "host header":
				req.Host = "foreign.example.invalid"
			case "authorization":
				req.Header.Set("Authorization", "Bearer foreign")
			case "quota":
				req.Header.Set("X-Goog-User-Project", "foreign-project")
			case "body":
				req.Body = io.NopCloser(strings.NewReader("data"))
			case "repeat":
				transport.sent = true
			}
			if response, err := transport.RoundTrip(req); response != nil || err != errBootIdentity || calls != 0 {
				t.Fatal("changed request reached credential transport")
			}
		})
	}
}

func TestGoogleBootInstanceWireCancellationAndRedirect(t *testing.T) {
	for _, fault := range []string{"headers", "body", "redirect"} {
		t.Run(fault, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Host != "compute.googleapis.com" || r.Method != "GET" {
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
				if address != "compute.googleapis.com:443" {
					t.Error("redirect or endpoint escaped", address)
					return nil, errBootIdentity
				}
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}
			defer client.CloseIdleConnections()
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			if err := readBootInstance(ctx, client, bootGoogleToken(), bootIdentityFixture()); err != errBootIdentity || calls.Load() != 1 {
				t.Fatal("cancellation/redirect did not stop one read", err, calls.Load())
			}
		})
	}
}

func TestGoogleBootInstanceConcurrentReadsRemainFresh(t *testing.T) {
	expected := bootIdentityFixture()
	raw, err := json.Marshal(bootInstanceFixture(expected))
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	client := &http.Client{Transport: escrowTransport(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(raw))}, nil
	})}
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			if err := readBootInstance(context.Background(), client, bootGoogleToken(), expected); err != nil {
				t.Error(err)
			}
		})
	}
	group.Wait()
	if calls.Load() != 8 {
		t.Fatal("cached or repeated instance reads", calls.Load())
	}
}

func TestGoogleBootInstanceDoesNotForwardContextHeaders(t *testing.T) {
	for _, header := range []string{"authorization", "x-goog-user-project", "x-http-method-override", "cookie"} {
		t.Run(header, func(t *testing.T) {
			expected := bootIdentityFixture()
			raw, err := json.Marshal(bootInstanceFixture(expected))
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			client := &http.Client{Transport: escrowTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if len(r.Header) != 1 || len(r.Header.Values("Authorization")) != 1 || r.Header.Get("Authorization") != "Bearer "+bootGoogleToken().value {
					t.Error("context headers escaped into the attached-account request")
				}
				return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(raw))}, nil
			})}
			ctx := callctx.SetHeaders(context.Background(), header, "fictional-context-value")
			err = readBootInstance(ctx, client, bootGoogleToken(), expected)
			if header == "authorization" || header == "x-goog-user-project" {
				if err != errBootIdentity || calls != 0 {
					t.Fatal("alternate credential or quota source was dispatched", calls)
				}
			} else if err != nil || calls != 1 {
				t.Fatal("failed to isolate unrelated context headers", err, calls)
			}
		})
	}
}
