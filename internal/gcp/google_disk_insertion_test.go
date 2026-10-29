// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGoogleDiskInsertionOperationBrackets(t *testing.T) {
	for _, native := range []bool{false, true} {
		for _, fault := range []string{"none", "first denied", "first malformed", "disk failure", "last denied", "last replaced", "last request", "last pending", "last duplicate", "last null", "last canceled", "last expired", "last backward"} {
			// Legacy cancellation and clock boundaries retain their original caller tests.
			if !native && (fault == "last canceled" || fault == "last expired" || fault == "last backward") {
				continue
			}
			t.Run(map[bool]string{false: "legacy", true: "google"}[native]+"/"+fault, func(t *testing.T) {
				a, operation, disk := diskInsertionFixture(t)
				r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", a.Account), identityProjectFixture, 200)
				var c *ReadClient
				var sdk string
				if native {
					c, _, sdk = googleSnapshotClientFixture(t, r)
				} else {
					c, sdk = testReadClient(t, "valid", 30*time.Second)
					if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
						t.Fatal(err)
					}
				}
				c.reuseIdentities()
				now := fixedClock()
				c.clock = func() time.Time { return now }
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				first, last := operation, operation
				switch fault {
				case "first malformed":
					first = `{`
				case "disk failure":
					disk = strings.Replace(disk, `"id":"2001"`, `"id":"2999"`, 1)
				case "last replaced":
					last = strings.Replace(last, `"id":"3001"`, `"id":"3999"`, 1)
				case "last request":
					last = strings.Replace(last, a.RequestID, "22222222-2222-4333-8444-555555555555", 1)
				case "last pending":
					last = strings.Replace(last, `"status":"DONE"`, `"status":"RUNNING"`, 1)
				case "last duplicate":
					last = `{"id":"3001",` + last[1:]
				case "last null":
					last = `{"httpErrorMessage":null,` + last[1:]
				}
				operations, disks := 0, 0
				base := r.base
				r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.Host != "compute.googleapis.com" {
						return base.RoundTrip(req)
					}
					if req.Method != "GET" || len(req.URL.Query()) != 1 || req.Header.Get("X-Goog-User-Project") != "example-project" {
						t.Fatal("broader read")
					}
					switch req.URL.Path {
					case "/compute/v1/projects/example-project/zones/us-central1-a/operations/operation-example":
						operations++
						if operations > 2 || req.URL.Query().Get("fields") != diskInsertionProjection {
							t.Fatal("operation retry/projection")
						}
						body, status := first, 200
						if operations == 2 {
							body = last
							switch fault {
							case "last canceled":
								cancel()
							case "last expired":
								now = now.Add(c.evidenceTTL)
							case "last backward":
								now = now.Add(-time.Second)
							}
						}
						if fault == "first denied" || operations == 2 && fault == "last denied" {
							body, status = `{"error":{"message":"sensitive detail"}}`, 403
						}
						return inheritedRoleHTTPResponse(req, body, status), nil
					case "/compute/v1/projects/example-project/zones/us-central1-a/disks/2001":
						disks++
						if operations != 1 || disks > 2 || req.URL.Query().Get("fields") != provisionedDiskProjection {
							t.Fatal("disk outside operation brackets")
						}
						return inheritedRoleHTTPResponse(req, disk, 200), nil
					default:
						t.Fatal("unexpected provider path")
						return nil, nil
					}
				})
				scriptResponseSequence(t, sdk, "compute_operations_describe_operation-example", first, last)
				scriptResponse(t, sdk, "compute_disks_describe_2001", disk, 0)
				if fault == "first denied" {
					scriptResponse(t, sdk, "compute_operations_describe_operation-example.1", "sensitive detail", 23)
				}
				if fault == "last denied" {
					scriptResponse(t, sdk, "compute_operations_describe_operation-example.2", "sensitive detail", 23)
				}
				got, err := c.observeProvisionedDiskInsertion(ctx, a)
				if (err == nil) != (fault == "none") || err != nil && strings.Contains(err.Error(), "sensitive") {
					t.Fatal("unsafe completion", err)
				}
				expected, _ := parseDiskInsertion([]byte(operation), a, fixedClock())
				retained := !strings.HasPrefix(fault, "first ")
				if retained && !bytes.Equal(got.operation, expected) || !retained && len(got.operation) != 0 {
					t.Fatal("original operation evidence retention")
				}
				wantDisk := fault == "none" || strings.HasPrefix(fault, "last ")
				if (len(got.disk.JSON()) > 0) != wantDisk {
					t.Fatal("disk evidence retention")
				}
				if fault != "none" && (!got.observedAt.IsZero() || !got.validUntil.IsZero()) {
					t.Fatal("failure granted freshness")
				}
				if fault == "none" && !got.disk.Matches(a.Account, a.Request, a.Disk, fixedClock()) {
					t.Fatal("missing original disk binding")
				}
				wantOps, wantDisks := 2, 2
				if strings.HasPrefix(fault, "first ") {
					wantOps, wantDisks = 1, 0
				}
				if fault == "disk failure" {
					wantOps, wantDisks = 1, 1
				}
				log := strings.Join(providerCommandLog(t, sdk), "\n")
				if native {
					if operations != wantOps || disks != wantDisks || strings.Contains(log, "compute operations") || strings.Contains(log, "compute disks") {
						t.Fatal("freshness or fallback", operations, disks)
					}
				} else if strings.Count(log, "operations describe operation-example") != wantOps || strings.Count(log, "disks describe 2001") != wantDisks {
					t.Fatal("legacy freshness")
				}
			})
		}
	}
}
