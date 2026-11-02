// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const googleRecordMetadataFixture = `{"bucket":"example-bucket","name":"locks/example.json","generation":"9007199254740993","metageneration":"1","size":"2","crc32c":"AAAAAA==","timeCreated":"2026-09-16T00:00:00.120Z"}`

// Independently generated with the installed SDK's Object decoder and the
// unchanged storage_sdk_records.py projection, not with the new Go adapter.
const googleRecordMetadataExpected = `[{"bucket": "example-bucket", "name": "locks/example.json", "generation": "9007199254740993", "metageneration": "1", "size": "2", "crc32c_hash": "AAAAAA==", "timeCreated": "2026-09-16T00:00:00.120000+00:00"}]` + "\n"

func recordMetadataIdentity() googleIdentityTarget {
	return googleIdentityTarget{"operator@example.com", "example-project", "123456789"}
}
func recordMetadataReaderFixture(t *testing.T, raw string, status int) (*googleIdentityReader, *int) {
	t.Helper()
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base := r.base
	calls := new(int)
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "storage.googleapis.com" {
			return base.RoundTrip(req)
		}
		*calls++
		if req.Method != "GET" || req.URL.EscapedPath() != "/storage/v1/b/example-bucket/o/locks%2Fexample.json" || req.URL.Query().Get("fields") != recordMetadataFields || len(req.URL.Query()) != 3 || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
			t.Fatal("unbound current metadata request")
		}
		return inheritedRoleHTTPResponse(req, raw, status), nil
	})
	return r, calls
}

func TestGoogleRecordMetadataFreshCanonical(t *testing.T) {
	r, calls := recordMetadataReaderFixture(t, googleRecordMetadataFixture, 200)
	c, runtime, sdk := googleSnapshotClientFixture(t, r)
	c.reuseIdentities()
	before := len(commandLog(t, sdk))
	target := sdkRecordReadTarget{Account: "operator@example.com", Project: "example-project", Bucket: "example-bucket", Object: "locks/example.json", Mode: "get"}
	for range 2 {
		got, err := c.readCurrentRecordMetadata(context.Background(), runtime, target, "123456789")
		if err != nil || string(got) != googleRecordMetadataExpected {
			t.Fatal("SDK projection changed", err, string(got))
		}
		desc, exists, err := parseObjectDescriptor(got, target.Bucket, target.Object)
		if err != nil || !exists || desc.Generation != 9007199254740993 || desc.Size != 2 || desc.TimeCreated.Nanosecond() != 120000000 {
			t.Fatal("descriptor changed", err)
		}
	}
	if *calls != 2 || len(commandLog(t, sdk)) != before || len(c.identities.entries) != 0 {
		t.Fatal("metadata cached or legacy dispatched")
	}
	for _, pair := range [][2]string{{"2026-09-16T00:00:00Z", "2026-09-16T00:00:00+00:00"}, {"2026-09-16T00:00:00.123456Z", "2026-09-16T00:00:00.123456+00:00"}, {"2026-09-16T00:00:00.000000Z", "2026-09-16T00:00:00+00:00"}} {
		raw := strings.Replace(googleRecordMetadataFixture, "2026-09-16T00:00:00.120Z", pair[0], 1)
		want := strings.Replace(googleRecordMetadataExpected, "2026-09-16T00:00:00.120000+00:00", pair[1], 1)
		got, err := googleRecordMetadataJSON([]byte(raw), "example-bucket", "locks/example.json")
		if err != nil || string(got) != want {
			t.Fatal("SDK timestamp changed", err)
		}
	}
}

func TestGoogleRecordMetadataRejectsProviderResponses(t *testing.T) {
	bad := []string{`{}`, `null`, `[]`, googleRecordMetadataFixture + `{}`, strings.Repeat(" ", recordMetadataLimit+1), strings.Replace(googleRecordMetadataFixture, `"bucket":`, `"unknown":true,"bucket":`, 1), strings.Replace(googleRecordMetadataFixture, `"name":`, `"name":"foreign","name":`, 1)}
	// Projection adds spaces, the CRC alias and the SDK timestamp spelling.
	// A provider body within the input bound must not exceed the old stdout
	// bound after normalization (base64 ignores CR/LF).
	padding := strings.Repeat(`\n`, (recordMetadataLimit-len(googleRecordMetadataFixture))/2)
	bad = append(bad, strings.Replace(googleRecordMetadataFixture, "AAAAAA==", padding+"AAAAAA==", 1))
	for _, key := range []string{"bucket", "name", "generation", "metageneration", "size", "crc32c", "timeCreated"} {
		bad = append(bad, strings.Replace(googleRecordMetadataFixture, `"`+key+`":`, `"`+strings.ToUpper(key)+`":`, 1))
	}
	for _, pair := range [][2]string{{`"example-bucket"`, `"foreign-bucket"`}, {`"locks/example.json"`, `"locks/foreign.json"`}, {`"9007199254740993"`, `null`}, {`"9007199254740993"`, `"9223372036854775808"`}, {`"9007199254740993"`, `"0"`}, {`"1"`, `"0"`}, {`"2"`, `"-1"`}, {`"2"`, `null`}, {`"AAAAAA=="`, `"invalid"`}, {`"2026-09-16T00:00:00.120Z"`, `"2026-09-16T00:00:00.123456789Z"`}, {`"2026-09-16T00:00:00.120Z"`, `"2026-09-16T00:00:00.120000000Z"`}, {`"2026-09-16T00:00:00.120Z"`, `"2026-09-16T00:00:00,123456789Z"`}, {`"2026-09-16T00:00:00.120Z"`, `"2026-09-16T00:00:00+01:00"`}, {`"2026-09-16T00:00:00.120Z"`, `"invalid"`}} {
		bad = append(bad, strings.Replace(googleRecordMetadataFixture, pair[0], pair[1], 1))
	}
	for i, raw := range bad {
		r, calls := recordMetadataReaderFixture(t, raw, 200)
		got, err := r.currentRecordMetadata(context.Background(), recordMetadataIdentity(), "example-bucket", "locks/example.json")
		if err == nil || len(got) != 0 || *calls != 1 {
			t.Fatal("invalid metadata accepted", i, err, *calls)
		}
	}
	for _, status := range []int{204, 302, 401, 403, 404, 409, 429, 500, 503} {
		r, calls := recordMetadataReaderFixture(t, `{"error":{"message":"SYNTHETIC_SECRET"}}`, status)
		got, err := r.currentRecordMetadata(context.Background(), recordMetadataIdentity(), "example-bucket", "locks/example.json")
		if status == 404 {
			if err != nil || string(got) != "[]\n" {
				t.Fatal("404 absence lost", err)
			}
		} else if err == nil || len(got) != 0 || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
			t.Fatal("failure hidden or leaked", status, err)
		}
		if *calls != 1 {
			t.Fatal("request retried", status, *calls)
		}
	}
}

func TestGoogleRecordMetadataIdentityAndSession(t *testing.T) {
	for _, fault := range []string{"account", "project", "number", "missing-number", "object", "mode", "prefix", "runtime", "executable", "environment", "canceled", "deadline", "timeout", "credential-replacement"} {
		t.Run(fault, func(t *testing.T) {
			r, calls := recordMetadataReaderFixture(t, googleRecordMetadataFixture, 200)
			c, runtime, sdk := googleSnapshotClientFixture(t, r)
			target := sdkRecordReadTarget{Account: "operator@example.com", Project: "example-project", Bucket: "example-bucket", Object: "locks/example.json", Mode: "get"}
			number := "123456789"
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "account":
				target.Account = "foreign@example.com"
			case "project":
				target.Project = "foreign-project"
			case "number":
				number = "987654321"
			case "missing-number":
				number = ""
			case "object":
				target.Object = "*"
			case "mode":
				target.Mode = "list"
			case "prefix":
				target.Prefix = "locks/"
			case "runtime":
				runtime = sdkRuntime{}
			case "executable":
				c.executable = "/foreign"
			case "environment":
				c.environment = nil
			case "canceled":
				cancel()
			case "deadline":
				c.commandTimeout = time.Nanosecond
			case "timeout":
				c.commandTimeout = readTimeout + time.Second
			case "credential-replacement":
				base := r.base
				r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					response, err := base.RoundTrip(req)
					if req.URL.Host == "cloudresourcemanager.googleapis.com" {
						if e := os.WriteFile(r.filename, []byte(`{}`), 0600); e != nil {
							t.Fatal(e)
						}
					}
					return response, err
				})
			}
			before := len(commandLog(t, sdk))
			got, err := c.readCurrentRecordMetadata(ctx, runtime, target, number)
			if fault == "credential-replacement" {
				if err != nil || string(got) != googleRecordMetadataExpected || *calls != 1 {
					t.Fatal("verified credential object not retained", err)
				}
			} else if err == nil || len(got) != 0 || *calls != 0 {
				t.Fatal("invalid request dispatched", fault, err, *calls)
			}
			if len(commandLog(t, sdk)) != before {
				t.Fatal("legacy fallback")
			}
		})
	}
}

func TestGoogleRecordMetadataHTTPS(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline", "stream-deadline"} {
		t.Run(mode, func(t *testing.T) {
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
				if mode == "stream-deadline" {
					_, _ = io.WriteString(w, `{"bucket":`)
					w.(http.Flusher).Flush()
				}
				if mode == "deadline" || mode == "stream-deadline" {
					<-req.Context().Done()
					return
				}
				_, _ = io.WriteString(w, googleRecordMetadataFixture)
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
			got, err := r.currentRecordMetadata(ctx, recordMetadataIdentity(), "example-bucket", "locks/example.json")
			if (err == nil) != (mode == "success") || (err != nil && len(got) != 0) || calls.Load() != 1 {
				t.Fatal("HTTPS boundary failed", err, calls.Load())
			}
			if err == nil && string(got) != googleRecordMetadataExpected {
				t.Fatal("canonical metadata changed")
			}
		})
	}
}

func TestGoogleRecordMetadataCapability(t *testing.T) {
	for _, fault := range []string{"method", "host", "scheme", "bucket", "object", "generation", "soft-deleted", "media", "fields", "duplicate", "quota", "cache", "range", "body", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			req, _ := http.NewRequest("GET", "https://storage.googleapis.com/storage/v1/b/example-bucket/o/locks%2Fexample.json", nil)
			q := req.URL.Query()
			q.Set("fields", recordMetadataFields)
			q.Set("alt", "json")
			q.Set("prettyPrint", "false")
			switch fault {
			case "method":
				req.Method = "DELETE"
			case "host":
				req.URL.Host = "foreign.invalid"
			case "scheme":
				req.URL.Scheme = "http"
			case "bucket":
				req.URL.Path = "/storage/v1/b/foreign-bucket/o/locks/example.json"
				req.URL.RawPath = ""
			case "object":
				req.URL.Path = "/storage/v1/b/example-bucket/o/locks/foreign.json"
				req.URL.RawPath = ""
			case "generation":
				q.Set("generation", "123")
			case "soft-deleted":
				q.Set("softDeleted", "true")
			case "media":
				q.Set("alt", "media")
			case "fields":
				q.Set("fields", "name")
			case "duplicate":
				q.Add("fields", recordMetadataFields)
			case "quota":
				q.Set("userProject", "foreign-project")
			case "cache":
				req.Header.Set("If-None-Match", "old")
			case "range":
				req.Header.Set("Range", "bytes=0-1")
			case "body":
				req.Body = io.NopCloser(strings.NewReader(`{}`))
			case "canceled":
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				req = req.WithContext(ctx)
			}
			req.URL.RawQuery = q.Encode()
			calls := 0
			transport := googleRecordMetadataHTTP{bucket: "example-bucket", object: "locks/example.json", base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { calls++; return nil, nil })}
			if _, err := transport.RoundTrip(req); err == nil || calls != 0 {
				t.Fatal("capability escaped", fault, calls)
			}
		})
	}
}

// Fixture representation follows the independently checked SDK projection.
// Keep deliberately malformed fields visible for the existing rejection tests.
func sdkRecordMetadataFixtureJSON(t *testing.T, metadata map[string]any) string {
	t.Helper()
	keys := []string{"bucket", "name", "generation", "metageneration", "size", "crc32c_hash", "timeCreated"}
	seen := map[string]bool{}
	for _, k := range keys {
		seen[k] = true
	}
	var extra []string
	for k := range metadata {
		if !seen[k] {
			extra = append(extra, k)
		}
	}
	sort.Strings(extra)
	keys = append(keys, extra...)
	var parts []string
	for _, key := range keys {
		value, ok := metadata[key]
		if !ok {
			continue
		}
		if key == "timeCreated" {
			if stamp, ok := value.(string); ok {
				parsed, err := time.Parse(time.RFC3339Nano, stamp)
				if err == nil {
					_, offset := parsed.Zone()
					if offset == 0 && parsed.Nanosecond()%1000 == 0 {
						layout := "2006-01-02T15:04:05"
						if parsed.Nanosecond() != 0 {
							layout += ".000000"
						}
						value = parsed.UTC().Format(layout) + "+00:00"
					}
				}
			}
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		k, _ := json.Marshal(key)
		parts = append(parts, string(k)+": "+string(encoded))
	}
	return "[{" + strings.Join(parts, ", ") + "}]\n"
}

func recordMetadataProviderFixture(t *testing.T, legacy []byte) (string, int) {
	t.Helper()
	var rows []map[string]json.RawMessage
	if json.Unmarshal(legacy, &rows) != nil || len(rows) > 1 {
		t.Fatal("invalid metadata fixture")
	}
	if len(rows) == 0 {
		return `{"error":{"code":404,"message":"missing synthetic object"}}`, 404
	}
	row := rows[0]
	if crc, ok := row["crc32c_hash"]; ok {
		row["crc32c"] = crc
		delete(row, "crc32c_hash")
	}
	raw, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw), 200
}

func TestGoogleRecordMetadataNoLegacyFallback(t *testing.T) {
	for _, status := range []int{403, 404, 429, 503} {
		r, calls := recordMetadataReaderFixture(t, `{"error":{"message":"SYNTHETIC_SECRET"}}`, status)
		c, runtime, sdk := googleSnapshotClientFixture(t, r)
		target := sdkRecordReadTarget{Account: "operator@example.com", Project: "example-project", Bucket: "example-bucket", Object: "locks/example.json", Mode: "get"}
		before := len(commandLog(t, sdk))
		got, err := c.readCurrentRecordMetadata(context.Background(), runtime, target, "123456789")
		if status == 404 {
			if err != nil || string(got) != "[]\n" {
				t.Fatal("native absence changed", err)
			}
		} else if err == nil || len(got) != 0 || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
			t.Fatal("native failure escaped", status, err)
		}
		if *calls != 1 || len(commandLog(t, sdk)) != before {
			t.Fatal("native failure retried or used SDK", status, *calls)
		}
	}
}
