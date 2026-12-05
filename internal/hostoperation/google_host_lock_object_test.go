// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostlock"
)

// The official client sends exactly the previous wire requests: one metadata
// read with the fixed projection and one conditioned media read of the
// observed generation, each with only the attached-account token.
func TestGoogleHostLockObjectAndMediaPreserveWire(t *testing.T) {
	target, _, _, _, _ := automationLockFixture(t, "", nil)
	token := escrowToken{value: "synthetic-test-token-not-a-credential", expires: time.Now().Add(time.Hour)}
	path := "b/" + url.PathEscape(target.Bucket) + "/o/" + url.PathEscape(target.ObjectName())
	for _, tc := range []struct {
		name, query, reply string
		read               func(*http.Client) ([]byte, error)
	}{
		{"metadata", url.Values{"fields": {automationLockFields}}.Encode(), `{"name":"fixture"}`, func(c *http.Client) ([]byte, error) {
			return googleHostLockObject(context.Background(), c, token, path, target)
		}},
		{"media", "alt=media&generation=1700000000000001&ifGenerationMatch=1700000000000001&ifMetagenerationMatch=3", "lock-bytes", func(c *http.Client) ([]byte, error) {
			return googleHostLockMedia(context.Background(), c, token, path, target, "1700000000000001", "3")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client := &http.Client{Transport: escrowTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Method != http.MethodGet || r.URL.Host != "storage.googleapis.com" || r.URL.EscapedPath() != "/storage/v1/b/"+target.Bucket+"/o/"+url.PathEscape(target.ObjectName()) || r.URL.RawQuery != tc.query || r.Body != nil || len(r.Header) != 2 || r.Header.Get("Authorization") != "Bearer "+token.value || r.Header.Get("Cache-Control") != "no-cache" {
					t.Fatal("wire request changed", r.URL.String(), r.Header)
				}
				return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(tc.reply))}, nil
			})}
			raw, err := tc.read(client)
			if err != nil || string(raw) != tc.reply || calls != 1 {
				t.Fatal("response not preserved or retried", err, calls)
			}
		})
	}
}

func TestGoogleHostLockMediaAdmission(t *testing.T) {
	target, _, _, _, _ := automationLockFixture(t, "", nil)
	token := escrowToken{value: "synthetic-token", expires: time.Now().Add(time.Hour)}
	path := "b/" + url.PathEscape(target.Bucket) + "/o/" + url.PathEscape(target.ObjectName())
	for _, tc := range []struct{ name, generation, metageneration, path string }{
		{"zero generation", "0", "3", path}, {"leading zero", "01", "3", path}, {"negative", "-1", "3", path},
		{"text", "x", "3", path}, {"overflow", "18446744073709551615", "3", path}, {"missing metageneration", "1", "", path},
		{"foreign object", "1", "3", "b/" + url.PathEscape(target.Bucket) + "/o/other.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client := &http.Client{Transport: escrowTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("x"))}, nil
			})}
			raw, err := googleHostLockMedia(context.Background(), client, token, tc.path, target, tc.generation, tc.metageneration)
			if err != hostlock.ErrUnavailable || raw != nil || calls != 0 {
				t.Fatal("admission did not fail closed", calls)
			}
		})
	}
}

func TestGoogleHostLockObjectRequestBoundary(t *testing.T) {
	target, _, _, _, _ := automationLockFixture(t, "", nil)
	sdkQuery := url.Values{"alt": {"media"}, "prettyPrint": {"false"}, "generation": {"7"}, "ifGenerationMatch": {"7"}, "ifMetagenerationMatch": {"3"}}
	for _, mode := range []string{"method", "host", "unescaped", "foreign object", "generation", "missing condition", "duplicate", "body", "fragment", "userinfo", "host-override", "repeat", "expiry", "canceled", "headers"} {
		t.Run(mode, func(t *testing.T) {
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://storage.googleapis.com/storage/v1/b/"+target.Bucket+"/o/"+url.PathEscape(target.ObjectName())+"?"+sdkQuery.Encode(), nil)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			tr := &googleHostLockObjectHTTP{client: &http.Client{Transport: escrowTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if len(r.Header) != 2 || r.Header.Get("Authorization") != "Bearer synthetic-token" {
					t.Fatal("header injection")
				}
				return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("x"))}, nil
			})}, token: escrowToken{value: "synthetic-token", expires: time.Now().Add(time.Hour)}, target: target, sdkQuery: sdkQuery, query: url.Values{"alt": {"media"}, "generation": {"7"}, "ifGenerationMatch": {"7"}, "ifMetagenerationMatch": {"3"}}, limit: 64 << 10}
			switch mode {
			case "method":
				req.Method = http.MethodDelete
			case "host":
				req.URL.Host = "foreign.example.invalid"
			case "unescaped":
				req.URL.RawPath = ""
				req.URL.Path = "/storage/v1/b/" + target.Bucket + "/o/" + target.ObjectName()
			case "foreign object":
				req.URL.RawPath = ""
				req.URL.Path = "/storage/v1/b/" + target.Bucket + "/o/other.json"
			case "generation":
				req.URL.RawQuery = strings.Replace(req.URL.RawQuery, "generation=7", "generation=8", 1)
			case "missing condition":
				q := req.URL.Query()
				q.Del("ifMetagenerationMatch")
				req.URL.RawQuery = q.Encode()
			case "duplicate":
				req.URL.RawQuery += "&alt=media"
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
			}
			res, err := tr.RoundTrip(req)
			if res != nil {
				_ = res.Body.Close()
			}
			if mode == "headers" {
				if err != nil || calls != 1 {
					t.Fatal("only the attached credential and cache policy may be sent")
				}
			} else if err != hostlock.ErrUnavailable || calls != 0 || tr.observed {
				t.Fatal("unsafe dispatch")
			}
		})
	}
}
