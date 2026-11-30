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
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const nativeBucketPolicyFixture = `{"bindings":[{"role":"roles/storage.objectUser","members":["serviceAccount:writer@example-project.iam.gserviceaccount.com"]}],"etag":"+/8="}`

func TestGoogleBackupBucketPolicySDKCompatibility(t *testing.T) {
	// Captured from SDK 586 storage Policy decoding and resource_printer.Print,
	// using fictional data; expected bytes are independent of the Go formatter.
	raw, err := os.ReadFile("testdata/backup_bucket_policy_sdk_compatibility.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct{ Input, Output string }
	if json.Unmarshal(raw, &cases) != nil || len(cases) != 6 {
		t.Fatal("invalid SDK fixture")
	}
	for _, tc := range cases {
		got, err := googleBackupBucketPolicyJSON([]byte(tc.Input))
		if err != nil || string(got) != tc.Output {
			t.Fatal("SDK printer differs", err)
		}
	}
	// The formatted response, not just compact provider JSON, is bounded.
	base := cases[0]
	padding := backupBucketPolicyLimit - len(base.Output)
	for _, extra := range []int{0, 1} {
		input := strings.Replace(base.Input, "user:example", "user:"+strings.Repeat("x", padding+extra)+"example", 1)
		got, err := googleBackupBucketPolicyJSON([]byte(input))
		if extra == 0 && (err != nil || len(got) != backupBucketPolicyLimit) {
			t.Fatal("exact output bound rejected", err)
		}
		if extra == 1 && (err == nil || len(got) != 0) {
			t.Fatal("oversized printed response accepted")
		}
	}
	for _, class := range []string{BackupHome, BackupDR} {
		r := backupDenyFixture(t, class)
		wire := backupIAMFixture(r)
		wire["etag"] = "+/8="
		got, err := googleBackupBucketPolicyJSON(backupBucketJSON(t, wire))
		if err != nil {
			t.Fatal(err)
		}
		wire["etag"] = "-_8="
		wantEtag, wantHash, err := compareBackupIAM(backupBucketJSON(t, wire), r)
		if err != nil {
			t.Fatal(err)
		}
		etag, hash, err := compareBackupIAM(got, r)
		if err != nil || etag != wantEtag || hash != wantHash {
			t.Fatal("canonical policy evidence changed", err)
		}
	}
}

func TestGoogleBackupBucketPolicyAdapter(t *testing.T) {
	for _, fault := range []string{"none", "denied", "absent", "quota", "transient", "redirect", "malformed", "null", "trailing", "duplicate", "alias", "nested alias", "condition", "null members", "empty member", "invalid etag", "surrogate", "invalid UTF8", "oversized", "canceled", "deadline", "identity", "project number"} {
		t.Run(fault, func(t *testing.T) {
			user, project := identityUserFixture, identityProjectFixture
			if fault == "identity" {
				user = strings.ReplaceAll(user, "operator@example.com", "foreign@example.com")
			}
			if fault == "project number" {
				project = strings.ReplaceAll(project, "123456789", "987654321")
			}
			r, _ := identityReaderFixture(t, user, project, 200)
			base, calls := r.base, 0
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "storage.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				q := req.URL.Query()
				if req.Method != "GET" || req.URL.Path != "/storage/v1/b/ctrldb-example/iam" || len(q) != 4 || q.Get("fields") != "bindings,etag" || q.Get("optionsRequestedPolicyVersion") != "3" || q.Get("prettyPrint") != "false" || q.Get("alt") != "json" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("read scope or identity changed")
				}
				raw, status := nativeBucketPolicyFixture, 200
				switch fault {
				case "denied":
					status = 403
				case "absent":
					status = 404
				case "quota":
					status = 429
				case "transient":
					status = 503
				case "redirect":
					status = 302
				case "malformed":
					raw = `{`
				case "null":
					raw = `null`
				case "trailing":
					raw += ` {}`
				case "duplicate":
					raw = strings.Replace(raw, `"etag":`, `"etag":"AQIDBA==","etag":`, 1)
				case "alias":
					raw = strings.Replace(raw, `"etag":`, `"ETAG":`, 1)
				case "nested alias":
					raw = strings.Replace(raw, `"role":`, `"ROLE":`, 1)
				case "condition":
					raw = strings.Replace(raw, `"role":`, `"condition":{"expression":"true"},"role":`, 1)
				case "null members":
					raw = strings.Replace(raw, `["serviceAccount:writer@example-project.iam.gserviceaccount.com"]`, `null`, 1)
				case "empty member":
					raw = strings.Replace(raw, `serviceAccount:writer@example-project.iam.gserviceaccount.com`, ``, 1)
				case "invalid etag":
					raw = strings.Replace(raw, `+/8=`, `invalid!`, 1)
				case "surrogate":
					raw = strings.Replace(raw, `roles/storage.objectUser`, `\ud800`, 1)
				case "invalid UTF8":
					raw = strings.Replace(raw, `roles/storage.objectUser`, string([]byte{255}), 1)
				case "oversized":
					raw = strings.Repeat(" ", backupBucketPolicyLimit+1)
				case "canceled":
					cancel()
				case "deadline":
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				if status != 200 {
					raw = `{"error":{"message":"sensitive provider detail"}}`
				}
				res := inheritedRoleHTTPResponse(req, raw, status)
				if status == 302 {
					res.Header.Set("Location", "https://foreign.invalid/")
				}
				return res, nil
			})
			target := googleBackupBucketPolicyTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, "ctrldb-example"}
			raw, err := r.backupBucketPolicy(ctx, target)
			wantCalls := 1
			if fault == "identity" || fault == "project number" {
				wantCalls = 0
			}
			if calls != wantCalls || (err == nil) != (fault == "none") {
				t.Fatal("dispatch or rejection mismatch", calls, err)
			}
			if err != nil && (len(raw) != 0 || strings.Contains(err.Error(), "sensitive")) {
				t.Fatal("failed read leaked evidence")
			}
			if err == nil && !strings.Contains(string(raw), `"etag": "-_8="`) {
				t.Fatal("SDK bytes-field representation changed")
			}
		})
	}
}

func TestGoogleBackupBucketPolicyReuse(t *testing.T) {
	r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
	base, calls, fail := r.base, 0, false
	r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "storage.googleapis.com" {
			return base.RoundTrip(req)
		}
		calls++
		if fail {
			return inheritedRoleHTTPResponse(req, `{}`, 503), nil
		}
		return inheritedRoleHTTPResponse(req, nativeBucketPolicyFixture, 200), nil
	})
	now := runTestNow
	c := &ReadClient{googleIdentity: r, commandTimeout: time.Second, clock: func() time.Time { return now }}
	c.reuseIdentities()
	common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
	check := func(ctx context.Context, want int, wantError bool) []byte {
		t.Helper()
		raw, err := c.readBackupBucketPolicy(ctx, common, "ctrldb-example")
		if calls != want || (err != nil) != wantError || (err != nil && len(raw) != 0) || (err == nil && !strings.Contains(string(raw), `"etag": "-_8="`)) {
			t.Fatal("cache boundary", calls, err)
		}
		return raw
	}
	ctx := context.Background()
	raw := check(ctx, 1, false)
	raw[0] = 'x'
	check(ctx, 1, false)
	noteProviderMutation("lock")
	check(ctx, 1, false)
	noteProviderMutation("storage")
	check(ctx, 2, false)
	check(withFreshReads(ctx), 3, false)
	now = now.Add(readDedupWindow)
	check(ctx, 4, false)
	fail = true
	check(withFreshReads(ctx), 5, true)
	check(ctx, 6, true)
	fail = false
	check(ctx, 7, false)
	common.projectNumber = "987654321"
	check(ctx, 7, true)
}

func TestGoogleBackupBucketPolicyObservation(t *testing.T) {
	for _, class := range []string{BackupHome, BackupDR} {
		for _, fault := range []string{"none", "etag drift", "policy drift", "late denial", "replacement", "metadata drift", "expired"} {
			t.Run(class+"/"+fault, func(t *testing.T) {
				r, original, bucket := backupBucketFixture(t, class)
				r.ProjectNumber = "123456789"
				bucket["projectNumber"] = r.ProjectNumber
				policy := backupIAMFixture(r)
				policy["etag"] = "AQIDBA=="
				goodPolicy := string(backupBucketJSON(t, policy))
				goodBucket := string(backupBucketJSON(t, bucket))
				reader, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
				c, _, sdk := googleSnapshotClientFixture(t, reader)
				now := time.Date(2026, 9, 18, 0, 1, 0, 0, time.UTC)
				c.clock = func() time.Time { return now }
				c.reuseIdentities()
				base, metadataCalls, policyCalls := reader.base, 0, 0
				var sequence []string
				reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.Host != "storage.googleapis.com" {
						return base.RoundTrip(req)
					}
					if req.Method != "GET" {
						t.Fatal("observation gained mutation capability")
					}
					raw, status := goodBucket, 200
					switch req.URL.Path {
					case "/storage/v1/b/" + original.Identity.Name:
						metadataCalls++
						sequence = append(sequence, "metadata")
						if metadataCalls == 3 {
							switch fault {
							case "replacement":
								raw = strings.Replace(raw, `"generation":"1234567890123456"`, `"generation":"1234567890123457"`, 1)
							case "metadata drift":
								raw = strings.Replace(raw, `"metageneration":"3"`, `"metageneration":"4"`, 1)
							case "expired":
								now = now.Add(time.Hour)
							}
						}
					case "/storage/v1/b/" + original.Identity.Name + "/iam":
						policyCalls++
						sequence = append(sequence, "policy")
						raw = goodPolicy
						if policyCalls == 2 {
							switch fault {
							case "etag drift":
								raw = strings.Replace(raw, "AQIDBA==", "BQYHCA==", 1)
							case "policy drift":
								raw = strings.Replace(raw, "roles/storage.objectUser", "roles/storage.admin", 1)
							case "late denial":
								status = 403
							}
						}
					default:
						t.Fatal("unexpected bucket target", req.URL.Path)
					}
					return inheritedRoleHTTPResponse(req, raw, status), nil
				})
				got, err := c.ObserveBackupIAM(withFreshReads(context.Background()), "operator@example.com", r, original)
				if (err == nil) != (fault == "none") || (err != nil && got != (BackupIAMObservation{})) {
					t.Fatal("observation rejection", err)
				}
				if fault == "none" {
					etag, hash, err := compareBackupIAM([]byte(goodPolicy), r)
					if err != nil || got.Etag != etag || got.PolicySHA256 != hash || got.Bucket.Original != original || got.ObservedAt != now || strings.Join(sequence, ",") != "metadata,metadata,policy,policy,metadata,metadata" {
						t.Fatal("lost bracket or original evidence", err, sequence)
					}
				}
				if policyCalls > 2 || metadataCalls > 4 {
					t.Fatal("replayed reads")
				}
				commands, err := os.ReadFile(filepath.Join(sdk, "commands.log"))
				if err != nil && !os.IsNotExist(err) {
					t.Fatal(err)
				}
				if strings.Contains(string(commands), "storage buckets") {
					t.Fatal("native failure fell back to SDK")
				}
			})
		}
	}
}

func TestGoogleBackupBucketPolicyRequestBoundary(t *testing.T) {
	for _, fault := range []string{"none", "host", "host override", "scheme", "path", "method", "body", "query", "duplicate", "fields", "version", "conditional", "range", "override", "fragment", "user", "invalid query"} {
		t.Run(fault, func(t *testing.T) {
			calls := 0
			tr := &googleBackupBucketPolicyHTTP{bucket: "ctrldb-example", base: identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				return inheritedRoleHTTPResponse(req, nativeBucketPolicyFixture, 200), nil
			})}
			req, err := http.NewRequest("GET", "https://storage.googleapis.com/storage/v1/b/ctrldb-example/iam?alt=json&prettyPrint=false&fields=bindings%2Cetag&optionsRequestedPolicyVersion=3", nil)
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "host":
				req.URL.Host = "foreign.invalid"
			case "host override":
				req.Host = "foreign.invalid"
			case "scheme":
				req.URL.Scheme = "http"
			case "path":
				req.URL.Path += "/foreign"
			case "method":
				req.Method = "POST"
			case "body":
				req.Body = io.NopCloser(strings.NewReader("{}"))
			case "query":
				req.URL.RawQuery = ""
			case "duplicate":
				req.URL.RawQuery += "&fields=bindings%2Cetag"
			case "fields":
				req.URL.RawQuery = strings.Replace(req.URL.RawQuery, "bindings%2Cetag", "etag", 1)
			case "version":
				req.URL.RawQuery = strings.Replace(req.URL.RawQuery, "Version=3", "Version=1", 1)
			case "conditional":
				req.Header.Set("If-None-Match", "etag")
			case "range":
				req.Header.Set("Range", "bytes=0-1")
			case "override":
				req.Header.Set("X-HTTP-Method-Override", "DELETE")
			case "fragment":
				req.URL.Fragment = "foreign"
			case "user":
				req.URL.User = url.User("foreign")
			case "invalid query":
				req.URL.RawQuery += "&bad=%zz"
			}
			res, err := tr.RoundTrip(req)
			if res != nil && res.Body != nil {
				_ = res.Body.Close()
			}
			if fault != "none" {
				if err == nil || calls != 0 {
					t.Fatal("unsafe request dispatched", calls, err)
				}
				return
			}
			if err != nil || calls != 1 {
				t.Fatal("valid request rejected", err)
			}
			if _, err := tr.RoundTrip(req); err == nil || calls != 1 {
				t.Fatal("request replayed")
			}
		})
	}
}

func TestGoogleBackupBucketPolicyAdmission(t *testing.T) {
	for _, fault := range []string{"nil client", "nil context", "canceled", "zero timeout", "large timeout", "account", "project", "number", "bucket"} {
		t.Run(fault, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			r.base = identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("invalid input dispatched"); return nil, nil })
			c := &ReadClient{googleIdentity: r, commandTimeout: time.Second}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			bucket := "ctrldb-example"
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "nil client":
				c = nil
			case "nil context":
				ctx = nil
			case "canceled":
				cancel()
			case "zero timeout":
				c.commandTimeout = 0
			case "large timeout":
				c.commandTimeout = readTimeout + time.Second
			case "account":
				common.account = "invalid"
			case "project":
				common.project = "../foreign"
			case "number":
				common.projectNumber = "foreign"
			case "bucket":
				bucket = "../foreign"
			}
			if raw, err := c.readBackupBucketPolicy(ctx, common, bucket); err == nil || len(raw) != 0 {
				t.Fatal("invalid input accepted")
			}
		})
	}
}

func TestGoogleBackupBucketPolicyHTTPS(t *testing.T) {
	for _, mode := range []string{"success", "redirect", "deadline", "cancel body"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				if req.Method != "GET" || req.Host != "storage.googleapis.com" || req.URL.Path != "/storage/v1/b/ctrldb-example/iam" || req.URL.Query().Get("fields") != "bindings,etag" || req.URL.Query().Get("optionsRequestedPolicyVersion") != "3" || req.Header.Get("Authorization") != "Bearer fictional-access" || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Error("HTTPS scope changed")
					w.WriteHeader(400)
					return
				}
				switch mode {
				case "redirect":
					w.Header().Set("Location", "https://foreign.invalid/sensitive")
					w.WriteHeader(302)
				case "deadline":
					<-req.Context().Done()
				case "cancel body":
					_, _ = io.WriteString(w, `{"bindings":[`)
					w.(http.Flusher).Flush()
					cancel()
					<-req.Context().Done()
				default:
					_, _ = io.WriteString(w, nativeBucketPolicyFixture)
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
				if req.URL.Host == "storage.googleapis.com" {
					return transport.RoundTrip(req)
				}
				return base.RoundTrip(req)
			})
			r.closeIdle = transport.CloseIdleConnections
			target := googleBackupBucketPolicyTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, "ctrldb-example"}
			raw, err := r.backupBucketPolicy(ctx, target)
			if calls.Load() != 1 || (err == nil) != (mode == "success") || (err != nil && (len(raw) != 0 || strings.Contains(err.Error(), "sensitive"))) {
				t.Fatal("HTTPS result, redirect or cancellation changed", err, calls.Load())
			}
			if err == nil && !strings.Contains(string(raw), `"etag": "-_8="`) {
				t.Fatal("HTTPS response lost canonical etag")
			}
		})
	}
}
