// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

type lockMediaBrokenBody struct{ closed *bool }

func (b lockMediaBrokenBody) Read(p []byte) (int, error) {
	return copy(p, "partial"), io.ErrUnexpectedEOF
}
func (b lockMediaBrokenBody) Close() error { *b.closed = true; return nil }

func lockMediaEncoded(t *testing.T, data []byte, encoding string) []byte {
	t.Helper()
	var out bytes.Buffer
	var w io.WriteCloser
	switch encoding {
	case "gzip":
		w = gzip.NewWriter(&out)
	case "deflate":
		w = zlib.NewWriter(&out)
	case "raw-deflate":
		var err error
		w, err = flate.NewWriter(&out, flate.DefaultCompression)
		if err != nil {
			t.Fatal(err)
		}
	default:
		return data
	}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestGoogleLockMediaAdapter(t *testing.T) {
	for _, mode := range []string{"plain", "partial-status", "gzip", "deflate", "raw-deflate", "empty", "oversize", "expanded-oversize", "wire-oversize", "broken", "generation", "denied", "absent", "quota", "unavailable", "redirect", "canceled", "during-body", "invalid-generation", "invalid-object"} {
		t.Run(mode, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base := r.base
			calls := 0
			closed := false
			target := googleLockMediaTarget{Identity: recordMetadataIdentity(), Bucket: "example-bucket", Object: "locks/example.json", Generation: 9007199254740993}
			want := []byte(`{"fictional":"lock"}`)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "storage.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if calls > 1 || req.URL.EscapedPath() != "/storage/v1/b/example-bucket/o/locks%2Fexample.json" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" || req.URL.Query().Get("generation") != "9007199254740993" || req.Header.Get("Range") != "bytes=0-32767" {
					t.Fatal("unbound media request")
				}
				data := want
				encoding := ""
				switch mode {
				case "gzip", "deflate", "raw-deflate":
					data = lockMediaEncoded(t, want, mode)
					encoding = mode
					if mode == "raw-deflate" {
						encoding = "deflate"
					}
				case "empty":
					data = nil
				case "oversize":
					data = bytes.Repeat([]byte("x"), googleLockMediaLimit+1)
				case "wire-oversize":
					data = bytes.Repeat([]byte("x"), int(readStdoutLimit)+1)
				case "expanded-oversize":
					data = lockMediaEncoded(t, bytes.Repeat([]byte("x"), googleLockMediaLimit+1), "gzip")
					encoding = "gzip"
				}
				status := 200
				switch mode {
				case "partial-status":
					status = 206
				case "denied":
					status = 403
				case "absent":
					status = 404
				case "quota":
					status = 429
				case "unavailable":
					status = 503
				case "redirect":
					status = 302
				}
				res := inheritedRoleHTTPResponse(req, string(data), status)
				res.ContentLength = int64(len(data))
				res.Header.Set("Content-Length", strconv.Itoa(len(data)))
				res.Header.Set("X-Goog-Generation", strconv.FormatInt(target.Generation, 10))
				if status == 206 {
					res.Header.Set("Content-Range", "bytes 0-"+strconv.Itoa(len(data)-1)+"/"+strconv.Itoa(len(data)))
				}
				if encoding != "" {
					res.Header.Set("Content-Encoding", encoding)
				}
				if mode == "broken" {
					res.Body = lockMediaBrokenBody{&closed}
				}
				if mode == "generation" {
					res.Header.Set("X-Goog-Generation", "124")
				}
				if mode == "during-body" {
					cancel()
				}
				return res, nil
			})
			if mode == "canceled" {
				cancel()
			}
			if mode == "invalid-generation" {
				target.Generation = 0
			}
			if mode == "invalid-object" {
				target.Object = "foreign/example.json"
			}
			got, err := r.lockMedia(ctx, target)
			success := mode == "plain" || mode == "partial-status" || mode == "gzip" || mode == "deflate" || mode == "raw-deflate"
			if success {
				if err != nil || !bytes.Equal(got, want) || calls != 1 {
					t.Fatal("media changed", err, calls)
				}
			} else if err == nil || len(got) != 0 {
				t.Fatal("unsafe result", err)
			}
			if mode == "broken" && !closed {
				t.Fatal("body leaked")
			}
			if mode == "canceled" || strings.HasPrefix(mode, "invalid-") {
				if calls != 0 {
					t.Fatal("invalid read dispatched")
				}
			} else if calls != 1 {
				t.Fatal("read retried or omitted", calls)
			}
		})
	}
}

func TestGoogleLockMediaDecodeRejectsBrokenEncoding(t *testing.T) {
	for _, encoding := range []string{"gzip", "deflate"} {
		if data, err := googleLockMediaDecode([]byte("broken"), encoding); err == nil || len(data) != 0 {
			t.Fatal("bad compressed bytes accepted")
		}
	}
}

func TestGoogleLockMediaReuse(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := 0
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "storage.googleapis.com" {
			return base.RoundTrip(req)
		}
		calls++
		res := inheritedRoleHTTPResponse(req, "{}", 200)
		res.ContentLength = 2
		return res, nil
	})
	c, runtime, sdk := googleSnapshotClientFixture(t, r)
	now := runTestNow
	c.clock = func() time.Time { return now }
	c.reuseIdentities()
	target := googleLockMediaTarget{recordMetadataIdentity(), "example-bucket", "locks/example.json", 124}
	before := len(commandLog(t, sdk))
	check := func(ctx context.Context, want int) {
		t.Helper()
		data, err := c.readDeploymentLockMedia(ctx, runtime, target)
		if err != nil || string(data) != "{}" || calls != want {
			t.Fatal("reuse changed", err, calls, want)
		}
		data[0] = 0
	}
	check(context.Background(), 1)
	check(context.Background(), 1)
	check(withFreshReads(context.Background()), 2)
	noteProviderMutation("lock")
	check(context.Background(), 2)
	noteProviderMutation("project")
	check(context.Background(), 3)
	now = now.Add(readDedupWindow)
	check(context.Background(), 4)
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if data, err := c.readDeploymentLockMedia(canceled, runtime, target); err == nil || len(data) != 0 || calls != 4 {
		t.Fatal("canceled cache read")
	}
	c.commandTimeout = readTimeout + time.Second
	if data, err := c.readDeploymentLockMedia(context.Background(), runtime, target); err == nil || len(data) != 0 || calls != 4 {
		t.Fatal("invalid timeout reused")
	}
	if len(commandLog(t, sdk)) != before {
		t.Fatal("legacy fallback")
	}
}

func TestGoogleLockMediaHTTPRejectsForeignAndRepeatedRequests(t *testing.T) {
	target := googleLockMediaTarget{recordMetadataIdentity(), "example-bucket", "locks/example.json", 124}
	for _, mode := range []string{"host", "scheme", "method", "object", "generation", "duplicate", "extra", "range", "body", "redirect-host", "fragment", "user", "repeat"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			transport := &googleLockMediaHTTP{target: target, base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				res := inheritedRoleHTTPResponse(req, "{}", 200)
				res.ContentLength = 2
				return res, nil
			})}
			req, err := http.NewRequest("GET", "https://storage.googleapis.com/storage/v1/b/example-bucket/o/locks%2Fexample.json?alt=media&generation=124&projection=full&prettyPrint=false", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Range", "bytes=0-32767")
			switch mode {
			case "host":
				req.URL.Host = "foreign.example"
			case "scheme":
				req.URL.Scheme = "http"
			case "method":
				req.Method = "DELETE"
			case "object":
				req.URL.Path = "/foreign"
				req.URL.RawPath = ""
			case "generation":
				req.URL.RawQuery = strings.Replace(req.URL.RawQuery, "generation=124", "generation=125", 1)
			case "duplicate":
				req.URL.RawQuery += "&generation=124"
			case "extra":
				req.URL.RawQuery += "&userProject=foreign-project"
			case "range":
				req.Header.Set("Range", "bytes=1-")
			case "body":
				req.Body = io.NopCloser(strings.NewReader("body"))
			case "redirect-host":
				req.Host = "foreign.example"
			case "fragment":
				req.URL.Fragment = "foreign"
			case "user":
				req.URL.User = url.User("foreign")
			case "repeat":
				res, err := transport.RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				if err := res.Body.Close(); err != nil {
					t.Fatal(err)
				}
			}
			res, err := transport.RoundTrip(req)
			want := 0
			if mode == "repeat" {
				want = 1
			}
			if err == nil || res != nil || calls != want {
				t.Fatal("unbound request dispatched", calls)
			}
		})
	}
}
