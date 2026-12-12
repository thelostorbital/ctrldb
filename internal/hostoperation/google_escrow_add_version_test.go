// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"hash/crc32"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestGoogleEscrowVersionPayloadAndBounds(t *testing.T) {
	for _, mode := range []string{"valid", "lost-before-read", "binary", "max-payload", "oversize-payload", "app", "ca", "two-regions", "wrong-regions", "throttled", "transient", "close-error", "read-error", "encoding", "response-limit", "response-oversize", "late-invalid"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			parent := "projects/example-project/secrets/ctrldb-staging-escrow-root"
			regions := []string{"us-central1"}
			value := []byte("synthetic-not-a-secret")
			switch mode {
			case "binary":
				value = []byte{0, 255, 128, 1, 13, 10}
			case "max-payload":
				value = bytes.Repeat([]byte{0xab}, 16<<10)
			case "oversize-payload":
				value = bytes.Repeat([]byte{0xab}, (16<<10)+1)
			case "app":
				parent = "projects/example-project/secrets/ctrldb-staging-app-reader"
			case "ca":
				parent = "projects/example-project/secrets/ctrldb-staging-mongodb-ca"
			case "two-regions", "wrong-regions":
				regions = append(regions, "us-east1")
			}
			original := bytes.Clone(value)
			calls := 0
			var sentBody io.ReadCloser
			client := escrowAPIClient()
			client.Transport = escrowTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				sentBody = r.Body
				if mode == "lost-before-read" {
					return nil, io.ErrUnexpectedEOF
				}
				if r.Method != "POST" || r.URL.String() != "https://secretmanager.googleapis.com/v1/"+parent+":addVersion" || r.GetBody != nil || len(r.Header) != 2 || r.Header.Get("Authorization") != "Bearer synthetic-token" || r.Header.Get("Content-Type") != "application/json" {
					t.Fatal("unsafe request")
				}
				raw, err := io.ReadAll(r.Body)
				if err != nil || int64(len(raw)) != r.ContentLength {
					t.Fatal("payload read failed")
				}
				var payload struct {
					Payload struct {
						Data []byte `json:"data"`
						CRC  string `json:"dataCrc32c"`
					} `json:"payload"`
				}
				if !escrowDecode(raw, &payload, "payload data dataCrc32c") || !bytes.Equal(payload.Payload.Data, value) || payload.Payload.CRC != strconv.FormatUint(uint64(crc32.Checksum(value, crc32.MakeTable(crc32.Castagnoli))), 10) {
					t.Fatal("payload/checksum changed")
				}
				clear(raw)
				clear(payload.Payload.Data)
				response := strings.ReplaceAll(escrowResponse(t), "ctrldb-staging-escrow-root", strings.TrimPrefix(parent, "projects/example-project/secrets/"))
				if mode == "two-regions" {
					response = strings.Replace(response, `[{"location":"us-central1"}]`, `[{"location":"us-east1"},{"location":"us-central1"}]`, 1)
				}
				if mode == "response-limit" {
					response += strings.Repeat(" ", (32<<10)-len(response))
				}
				if mode == "response-oversize" {
					response += strings.Repeat(" ", (32<<10)+1-len(response))
				}
				if mode == "late-invalid" {
					cancel()
					response = strings.Replace(response, `"state":"ENABLED"`, `"state":"DISABLED"`, 1)
				}
				status := 200
				header := http.Header{}
				if mode == "throttled" {
					status = 429
				}
				if mode == "transient" {
					status = 503
				}
				if mode == "encoding" {
					header.Set("Content-Encoding", "gzip")
				}
				body := io.NopCloser(strings.NewReader(response))
				if mode == "read-error" || mode == "close-error" {
					body = &escrowAddFaultBody{Reader: strings.NewReader(response), readFailure: mode == "read-error", closeFailure: mode == "close-error"}
				}
				return &http.Response{StatusCode: status, Header: header, Body: body}, nil
			})
			got, err := addEscrowVersion(ctx, client, parent, "123456789", regions, escrowToken{"synthetic-token", time.Now().Add(time.Hour)}, value, time.Now().UTC().Add(-time.Second))
			valid := mode == "valid" || mode == "binary" || mode == "max-payload" || mode == "app" || mode == "ca" || mode == "two-regions" || mode == "response-limit"
			wantCalls := 1
			if mode == "oversize-payload" {
				wantCalls = 0
			}
			if (err == nil) != valid || calls != wantCalls || (valid && got.Version == "") || (!valid && got.Version != "") {
				t.Fatal("wrong write result", err, calls)
			}
			if !bytes.Equal(value, original) {
				t.Fatal("caller payload altered")
			}
			if sentBody != nil {
				remaining, readErr := io.ReadAll(sentBody)
				if readErr != nil || len(remaining) != 0 {
					t.Fatal("completed upload body still readable")
				}
			}
		})
	}
}

type escrowAddFaultBody struct {
	io.Reader
	readFailure, closeFailure bool
}

func (b *escrowAddFaultBody) Read(p []byte) (int, error) {
	if b.readFailure {
		return 0, errors.New("synthetic private read error")
	}
	return b.Reader.Read(p)
}
func (b *escrowAddFaultBody) Close() error {
	if b.closeFailure {
		return errors.New("synthetic private close error")
	}
	return nil
}

func TestGoogleEscrowVersionAdmission(t *testing.T) {
	for _, mode := range []string{"nil-context", "canceled", "nil-client", "nil-transport", "parent", "number", "token", "expiry", "empty-value", "empty-regions"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			parent := "projects/example-project/secrets/ctrldb-staging-escrow-root"
			number := "123456789"
			token := escrowToken{"synthetic-token", time.Now().Add(time.Hour)}
			value := []byte("synthetic")
			regions := []string{"us-central1"}
			calls := 0
			client := &http.Client{Transport: escrowTransport(func(*http.Request) (*http.Response, error) { calls++; return nil, errors.New("unexpected") })}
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
			case "parent":
				parent = "projects/example-project/locations/us-central1/secrets/foreign"
			case "number":
				number = "0123"
			case "token":
				token.value = ""
			case "expiry":
				token.expires = time.Now().Add(30 * time.Second)
			case "empty-value":
				value = nil
			case "empty-regions":
				regions = nil
			}
			got, err := addEscrowVersion(ctx, client, parent, number, regions, token, value, time.Now())
			if err != errEscrow || got != (EscrowVersionWrite{}) || calls != 0 {
				t.Fatal("mutation before admission", err, calls)
			}
		})
	}
}

func TestGoogleEscrowVersionPayloadGuard(t *testing.T) {
	parent := "projects/example-project/secrets/ctrldb-staging-escrow-root"
	value := []byte("synthetic")
	checksum := "123"
	for _, mode := range []string{"valid", "parent", "value", "checksum", "duplicate", "unknown", "alias", "null", "trailing"} {
		t.Run(mode, func(t *testing.T) {
			raw, err := json.Marshal(map[string]any{"parent": parent, "payload": map[string]any{"data": value, "dataCrc32c": checksum}})
			if err != nil {
				t.Fatal(err)
			}
			s := string(raw)
			switch mode {
			case "parent":
				s = strings.Replace(s, parent, "projects/foreign-project/secrets/ctrldb-staging-escrow-root", 1)
			case "value":
				s = strings.Replace(s, "c3ludGhldGlj", "Zm9yZWlnbg==", 1)
			case "checksum":
				s = strings.Replace(s, `"123"`, `"124"`, 1)
			case "duplicate":
				s = `{"parent":"foreign",` + s[1:]
			case "unknown":
				s = `{"extra":true,` + s[1:]
			case "alias":
				s = strings.Replace(s, `"dataCrc32c"`, `"data_crc32c"`, 1)
			case "null":
				s = strings.Replace(s, `"123"`, `null`, 1)
			case "trailing":
				s += "{}"
			}
			if matchingGoogleEscrowPayload([]byte(s), parent, value, checksum) != (mode == "valid") {
				t.Fatal("payload guard changed request")
			}
		})
	}
}

func TestGoogleEscrowVersionRequestBoundary(t *testing.T) {
	for _, mode := range []string{"method", "host", "path", "query", "duplicate", "fragment", "userinfo", "host-override", "repeat", "expired", "canceled-during", "payload", "headers"} {
		t.Run(mode, func(t *testing.T) {
			req, err := http.NewRequestWithContext(context.Background(), "POST", "https://secretmanager.googleapis.com/v1/projects/example-project/secrets/ctrldb-staging-escrow-root:addVersion?%24alt=json%3Benum-encoding%3Dint", strings.NewReader("{}"))
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			body := newEscrowBody([]byte("{}"))
			defer func() { _ = body.Close() }()
			tr := &googleEscrowAddVersionHTTP{client: &http.Client{Transport: escrowTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if len(r.Header) != 2 || r.Header.Get("Authorization") != "Bearer synthetic-token" || r.GetBody != nil {
					t.Fatal("injected credentials/replay")
				}
				return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
			})}, token: escrowToken{"synthetic-token", time.Now().Add(time.Hour)}, path: "/v1/projects/example-project/secrets/ctrldb-staging-escrow-root:addVersion", body: body, length: 2, matches: func([]byte) bool { return mode != "payload" }}
			switch mode {
			case "method":
				req.Method = "GET"
			case "host":
				req.URL.Host = "foreign.example.invalid"
			case "path":
				req.URL.Path += "/versions/latest:access"
			case "query":
				req.URL.RawQuery = "alt=json"
			case "duplicate":
				req.URL.RawQuery += "&%24alt=json%3Benum-encoding%3Dint"
			case "fragment":
				req.URL.Fragment = "x"
			case "userinfo":
				req.URL.User = url.User("foreign")
			case "host-override":
				req.Host = "foreign.example.invalid"
			case "repeat":
				tr.sent = true
			case "expired":
				tr.token.expires = time.Now()
			case "canceled-during":
				ctx, cancel := context.WithCancel(req.Context())
				defer cancel()
				req = req.WithContext(ctx)
				tr.matches = func([]byte) bool { cancel(); return true }
			case "headers":
				req.Header["authorization"] = []string{"foreign"}
				req.Header["x-goog-user-project"] = []string{"foreign"}
				req.Header.Set("X-HTTP-Method-Override", "DELETE")
				req.Header.Set("Cookie", "foreign")
			}
			response, err := tr.RoundTrip(req)
			if response != nil {
				_ = response.Body.Close()
			}
			if mode == "headers" {
				if err != nil || calls != 1 || !tr.observed {
					t.Fatal("original headers changed")
				}
				if _, err = tr.RoundTrip(req); err == nil || calls != 1 {
					t.Fatal("write redispatched")
				}
			} else if err != errEscrow || calls != 0 || tr.observed {
				t.Fatal("unsafe dispatch", err, calls)
			}
		})
	}
}

func TestGoogleEscrowVersionWireCancellationAndRedirect(t *testing.T) {
	for _, mode := range []string{"headers", "body", "redirect"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			stopped := make(chan struct{})
			release := make(chan struct{})
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				if r.Host != "secretmanager.googleapis.com" || r.Method != "POST" {
					t.Error("wire target changed")
				}
				if mode == "redirect" {
					w.Header().Set("Location", "https://foreign.example.invalid/forbidden")
					w.WriteHeader(307)
					return
				}
				if mode == "body" {
					w.WriteHeader(200)
					w.(http.Flusher).Flush()
				}
				select {
				case <-r.Context().Done():
					close(stopped)
				case <-release:
				}
			}))
			defer server.Close()
			defer close(release)
			client := server.Client()
			tr := client.Transport.(*http.Transport)
			tr.TLSClientConfig.ServerName = "example.com"
			tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				if address != "secretmanager.googleapis.com:443" {
					t.Error("endpoint escaped")
					return nil, errEscrow
				}
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}
			defer client.CloseIdleConnections()
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			got, err := addEscrowVersion(ctx, client, "projects/example-project/secrets/ctrldb-staging-escrow-root", "123456789", []string{"us-central1"}, escrowToken{"synthetic-token", time.Now().Add(time.Hour)}, []byte("synthetic"), time.Now().UTC().Add(-time.Second))
			if err != errEscrow || got != (EscrowVersionWrite{}) || calls.Load() != 1 {
				t.Fatal("uncertain write retried/accepted", err, calls.Load())
			}
			if mode != "redirect" {
				select {
				case <-stopped:
				case <-time.After(time.Second):
					t.Fatal("server did not observe cancellation")
				}
			}
		})
	}
}
