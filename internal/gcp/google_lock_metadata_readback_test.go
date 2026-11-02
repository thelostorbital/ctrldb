// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestGoogleLockMetadataReadback(t *testing.T) {
	for _, mode := range []string{"none", "replacement", "metadata-change", "checksum", "wrong-name", "wrong-bucket", "missing-meta", "media-corruption", "tamper", "denied", "absent", "quota", "unavailable", "project-change", "expired", "rollback", "expires-during-read", "rollback-during-read", "canceled", "foreign-client", "missing-submission"} {
		t.Run(mode, func(t *testing.T) {
			var expected []byte
			if mode == "none" {
				baseline, legacy, _, _ := lockReadbackFixture(t, "")
				if _, err := baseline.journal.verifyReadback(context.Background(), legacy); err != nil {
					t.Fatal("legacy baseline", err)
				}
				var err error
				expected, err = os.ReadFile(baseline.journal.path("readback"))
				if err != nil {
					t.Fatal(err)
				}
			}
			f, c, sdk, sdkCalls := lockReadbackFixture(t, mode)
			before, err := os.ReadFile(f.runtime.python + ".before")
			if err != nil {
				t.Fatal(err)
			}
			after, err := os.ReadFile(f.runtime.python + ".after")
			if err != nil {
				t.Fatal(err)
			}
			user, _ := json.Marshal(map[string]any{"email": f.journal.target.Account, "verified_email": true})
			r, _ := identityReaderFixture(t, string(user), identityProjectFixture, 200)
			base := r.base
			calls, mediaCalls := 0, 0
			start := len(commandLog(t, sdk))
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "storage.googleapis.com" {
					if mode == "project-change" && calls == 2 && req.URL.Host == "cloudresourcemanager.googleapis.com" {
						return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"), 200), nil
					}
					return base.RoundTrip(req)
				}
				if req.URL.Query().Get("alt") == "media" {
					mediaCalls++
					if calls != 1 || mediaCalls != 1 || req.URL.Query().Get("generation") != "124" || req.URL.Path != "/storage/v1/b/"+f.journal.target.Bucket+"/o/"+f.journal.target.Object {
						t.Fatal("lost pinned media bracket")
					}
					content := string(f.journal.target.Content)
					if mode == "media-corruption" {
						content += " "
					}
					res := inheritedRoleHTTPResponse(req, content, 200)
					res.ContentLength = int64(len(content))
					return res, nil
				}
				calls++
				target := f.journal.target
				if calls > 2 || req.Method != "GET" || req.URL.Path != "/storage/v1/b/"+target.Bucket+"/o/"+target.Object || req.URL.Query().Get("fields") != recordMetadataFields || len(req.URL.Query()) != 3 {
					t.Fatal("unbound metadata readback")
				}
				if mediaCalls != calls-1 {
					t.Fatal("lost metadata/media bracket", calls, mediaCalls)
				}
				selected := before
				if calls == 2 {
					selected = after
				}
				raw, status := recordMetadataProviderFixture(t, selected)
				switch mode {
				case "denied":
					status = 403
				case "absent":
					status = 404
				case "quota":
					status = 429
				case "unavailable":
					status = 503
				case "tamper":
					if err := os.WriteFile(f.journal.path("intent"), []byte(`{}`), 0600); err != nil {
						t.Fatal(err)
					}
				}
				return inheritedRoleHTTPResponse(req, raw, status), nil
			})
			c.googleIdentity = r
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "expired":
				c.clock = func() time.Time { return f.now.Add(time.Minute) }
			case "rollback":
				c.clock = func() time.Time { return f.now.Add(-time.Second) }
			case "expires-during-read", "rollback-during-read":
				c.clock = func() time.Time {
					if calls > 0 {
						if mode == "expires-during-read" {
							return f.now.Add(time.Minute)
						}
						return f.now.Add(-time.Second)
					}
					return f.now
				}
			case "canceled":
				cancel()
			case "foreign-client":
				c, _ = testReadClient(t, "valid", 5*time.Second)
			case "missing-submission":
				f.journal.submitted = nil
			}
			got, err := f.journal.verifyReadback(ctx, c)
			if mode == "none" {
				if err != nil || !bytes.Equal(got.Bytes, f.journal.target.Content) || got.Descriptor.Generation != 124 || calls != 2 || mediaCalls != 1 {
					t.Fatal("native readback changed", err, calls)
				}
				actual, e := os.ReadFile(f.journal.path("readback"))
				if e != nil || !bytes.Equal(actual, expected) {
					t.Fatal("durable readback changed", e)
				}
			} else {
				if err == nil || len(got.Bytes) != 0 || got.Descriptor.Generation != 0 {
					t.Fatal("unsafe readback accepted", mode)
				}
				if _, e := os.Stat(f.journal.path("readback")); !os.IsNotExist(e) {
					t.Fatal("partial durable verification", e)
				}
			}
			if mode == "denied" || mode == "absent" || mode == "quota" || mode == "unavailable" {
				if calls != 1 {
					t.Fatal("failed read retried", calls)
				}
			}
			if mode == "expired" || mode == "rollback" || mode == "canceled" || mode == "foreign-client" || mode == "missing-submission" {
				if calls != 0 || len(commandLog(t, sdk)) != start {
					t.Fatal("invalid admission dispatched")
				}
			}
			if _, e := os.Stat(sdkCalls); !os.IsNotExist(e) {
				t.Fatal("SDK metadata dispatched", e)
			}
			for _, cmd := range commandLog(t, sdk)[start:] {
				// readIdentity still discovers the pinned SDK runtime once;
				// this local info query is not a provider API or fallback.
				if cmd == "info --format=json(basic.python_location,basic.version,installation.sdk_root) --quiet --verbosity=error" {
					continue
				}
				t.Fatal("unexpected legacy API or mutation", cmd)
			}
			priorCalls, priorMedia, priorCommands := calls, mediaCalls, len(commandLog(t, sdk))
			if _, err := f.journal.verifyReadback(context.Background(), c); err == nil || calls != priorCalls || mediaCalls != priorMedia || len(commandLog(t, sdk)) != priorCommands {
				t.Fatal("readback replay reached provider")
			}
		})
	}
}
