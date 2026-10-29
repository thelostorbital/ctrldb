// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGoogleSubmittedDiskReadback(t *testing.T) {
	var baselineDisk, baselineOperation []byte
	for _, native := range []bool{false, true} {
		for _, fault := range []string{"none", "zero", "request", "replacement", "attached", "pending", "changed", "canceled", "expired", "unknown", "duplicate", "malformed", "denied"} {
			t.Run(map[bool]string{false: "legacy", true: "google"}[native]+"/"+fault, func(t *testing.T) {
				a, op, disk := diskInsertionFixture(t)
				reader, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", a.Account), identityProjectFixture, 200)
				var c *ReadClient
				var sdk string
				if native {
					c, _, sdk = googleSnapshotClientFixture(t, reader)
				} else {
					c, sdk = testReadClient(t, "valid", 30*time.Second)
					if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
						t.Fatal(err)
					}
				}
				raw := strings.Replace(op, `"id":"3001"`, `"kind":"compute#operation","id":"3001"`, 1)
				target := sdkDiskInsertTarget{Account: a.Account, Project: a.Request.Project, Zone: a.Request.Zone, RequestID: a.RequestID, Body: a.Request.Body}
				s, err := parseDiskSubmission([]byte(raw), target, a.DispatchedAt, fixedClock())
				if err != nil {
					t.Fatal(err)
				}
				initial := disk
				switch fault {
				case "unknown":
					initial = strings.TrimSuffix(initial, "}") + `,"unexpected":true}`
				case "duplicate":
					initial = strings.TrimSuffix(initial, "}") + `,"id":"2001"}`
				case "malformed":
					initial = `{`
				case "zero":
					s = diskSubmission{}
				case "request":
					a.Request.Project = "foreign-project"
				case "replacement":
					initial = strings.Replace(initial, `"id":"2001"`, `"id":"2999"`, 1)
				case "attached":
					initial = strings.Replace(initial, `"id":"2001"`, `"users":["foreign-instance"],"id":"2001"`, 1)
				case "pending":
					op = strings.Replace(op, `"status":"DONE"`, `"status":"RUNNING"`, 1)
				case "changed":
					disk = strings.Replace(disk, `"https://www.googleapis.com/compute/v1/`, `"https://compute.googleapis.com/compute/v1/`, 1)
				case "expired":
					calls := 0
					c.clock = func() time.Time {
						calls++
						if calls > 3 {
							return fixedClock().Add(time.Hour)
						}
						return fixedClock()
					}
				}
				calls, base := 0, reader.base
				reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.Host != "compute.googleapis.com" {
						return base.RoundTrip(req)
					}
					if strings.Contains(req.URL.Path, "/operations/") {
						if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/zones/us-central1-a/operations/operation-example" || req.URL.Query().Get("fields") != diskInsertionProjection || len(req.URL.Query()) != 1 {
							t.Fatal("original operation request scope")
						}
						return inheritedRoleHTTPResponse(req, op, 200), nil
					}
					calls++
					if calls > 3 || req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/zones/us-central1-a/disks/2001" || req.URL.Query().Get("fields") != provisionedDiskProjection || len(req.URL.Query()) != 1 || req.Header.Get("X-Goog-User-Project") != "example-project" {
						t.Fatal("original disk request scope")
					}
					body, status := initial, 200
					if calls > 1 {
						body = disk
					}
					if fault == "denied" {
						body, status = `{"error":{"message":"sensitive detail"}}`, 403
					}
					return inheritedRoleHTTPResponse(req, body, status), nil
				})
				if !native {
					scriptResponseSequence(t, sdk, "compute_disks_describe_2001", initial, disk, disk)
					if fault == "denied" {
						scriptResponse(t, sdk, "compute_disks_describe_2001.1", "denied", 23)
					}
				}

				scriptResponse(t, sdk, "compute_operations_describe_operation-example", op, 0)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if fault == "canceled" {
					cancel()
				}
				beforeCommands := len(commandLog(t, sdk))
				got, err := c.observeSubmittedDisk(ctx, s, a.Request)
				if fault == "none" {
					if err != nil || got.observedAt.IsZero() || !got.disk.Matches(a.Account, a.Request, a.Disk, fixedClock()) {
						t.Fatal("missing completed original readback", err)
					}
					if !native {
						baselineDisk, baselineOperation = got.disk.JSON(), bytes.Clone(got.operation)
					} else if !bytes.Equal(baselineDisk, got.disk.JSON()) || !bytes.Equal(baselineOperation, got.operation) {
						t.Fatal("transport changed canonical disk or operation proof")
					}
				} else if err == nil || !got.observedAt.IsZero() {
					t.Fatal("unsafe completion", fault)
				}
				if native {
					want := 1
					if fault == "none" || fault == "changed" || fault == "expired" {
						want = 3
					}
					if fault == "zero" || fault == "request" || fault == "canceled" {
						want = 0
					}
					if calls != want {
						t.Fatal("native dispatch or fallback", calls, want)
					}
				}
				if err != nil && strings.Contains(err.Error(), "sensitive") {
					t.Fatal("provider details leaked")
				}
				log := commandLog(t, sdk)[beforeCommands:]
				if (fault == "zero" || fault == "request" || fault == "canceled") && len(log) != 0 {
					t.Fatal("invalid input reached provider", log)
				}
				for _, line := range log {
					if native && (strings.Contains(line, "disks describe") || strings.Contains(line, "operations describe")) {
						t.Fatal("legacy disk fallback", line)
					}
					if strings.Contains(line, "disks describe") && !strings.Contains(line, "disks describe 2001 ") {
						t.Fatal("name fallback", line)
					}
					if strings.Contains(line, "operations list") || strings.Contains(line, " create ") || strings.Contains(line, " delete ") {
						t.Fatal("unexpected search/mutation", line)
					}
				}
			})
		}
	}
}

func TestGoogleOriginalDiskFailuresAndAdmission(t *testing.T) {
	for _, fault := range []string{"403", "404", "429", "503", "oversized", "identity", "project number", "name selector", "zone", "deadline", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			user := identityUserFixture
			if fault == "identity" {
				user = strings.ReplaceAll(user, "operator@", "foreign@")
			}
			r, _ := identityReaderFixture(t, user, identityProjectFixture, 200)
			calls, base := 0, r.base
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if fault == "deadline" {
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				code := map[string]int{"403": 403, "404": 404, "429": 429, "503": 503}[fault]
				body := `{"error":{"message":"sensitive detail"}}`
				if fault == "oversized" {
					code, body = 200, strings.Repeat(" ", int(readStdoutLimit)+1)
				}
				return inheritedRoleHTTPResponse(req, body, code), nil
			})
			c := &ReadClient{googleIdentity: r, commandTimeout: 100 * time.Millisecond, clock: fixedClock}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			id, zone := "2001", "us-central1-a"
			if fault == "project number" {
				common.projectNumber = "987654321"
			}
			if fault == "name selector" {
				id = "example-disk"
			}
			if fault == "zone" {
				zone = "../other"
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			raw, err := c.readOriginalDisk(ctx, common, zone, id)
			want := 1
			if fault == "identity" || fault == "project number" || fault == "name selector" || fault == "zone" || fault == "canceled" {
				want = 0
			}
			if err == nil || len(raw) != 0 || calls != want || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("unsafe/retried disk observation", err, calls)
			}
		})
	}
}

func TestGoogleOriginalDiskCapability(t *testing.T) {
	target := googleOriginalDiskTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, "us-central1-a", "2001"}
	for _, fault := range []string{"host", "project", "zone", "name", "query", "conditional", "method", "body", "scheme", "fragment", "user", "host override"} {
		t.Run(fault, func(t *testing.T) {
			req, _ := http.NewRequest("GET", "https://compute.googleapis.com"+target.path(), nil)
			switch fault {
			case "host":
				req.URL.Host = "other.invalid"
			case "project":
				req.URL.Path = strings.Replace(req.URL.Path, "example-project", "foreign-project", 1)
			case "zone":
				req.URL.Path = strings.Replace(req.URL.Path, "us-central1-a", "us-east1-b", 1)
			case "name":
				req.URL.Path = strings.Replace(req.URL.Path, "2001", "example-disk", 1)
			case "query":
				req.URL.RawQuery = "fields=name"
			case "conditional":
				req.Header.Set("If-None-Match", "etag")
			case "method":
				req.Method = "DELETE"
			case "body":
				req.Body = io.NopCloser(strings.NewReader("{}"))
			case "scheme":
				req.URL.Scheme = "http"
			case "fragment":
				req.URL.Fragment = "extra"
			case "user":
				req.URL, _ = req.URL.Parse("https://other@compute.googleapis.com" + target.path())
			case "host override":
				req.Host = "other.invalid"
			}
			transport := &googleOriginalDiskHTTP{target: target, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unsafe capability dispatched"); return nil, nil })}
			if _, err := transport.RoundTrip(req); err == nil {
				t.Fatal("unsafe capability accepted")
			}
		})
	}
}
