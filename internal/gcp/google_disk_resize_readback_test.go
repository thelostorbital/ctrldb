// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestGoogleDiskResizeReadback(t *testing.T) {
	for _, fault := range []string{"none", "first denied", "first replaced", "last denied", "last replaced", "last changed", "capacity", "disk replaced", "last malformed", "last canceled", "last expired", "missing original", "project", "initial canceled"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, host, submission, op := resizeReadbackFixture(t)
			_, instance, boot, data := hostDiskFixture(t)
			boot = capacityResponse(boot, "20", "pd-balanced")
			data = capacityResponse(data, "200", "pd-ssd")
			var b bytes.Buffer
			if json.Indent(&b, []byte(op), "", "  ") != nil {
				t.Fatal("fixture")
			}
			b.WriteByte('\n')
			completed := bytes.Clone(b.Bytes())
			// The legacy fixture models the SDK printer; retain a complete independent
			// baseline rather than relaxing the operation evidence comparison.
			scriptResponse(t, sdk, "compute_operations_describe_operation-example", string(completed), 0)
			var legacy diskResizeObservation
			if fault == "none" {
				var err error
				legacy, err = c.observeResizedDisk(context.Background(), submission, host, HostDiskCapacity{20, "pd-balanced"}, HostDiskCapacity{200, "pd-ssd"}, "123456789", fixedClock().Add(time.Minute))
				if err != nil {
					t.Fatal("legacy baseline", err)
				}
			}
			r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", host.Account), identityProjectFixture, 200)
			c.googleIdentity = r
			c.reuseIdentities()
			at, until := fixedClock(), fixedClock().Add(time.Minute)
			c.clock = func() time.Time { return at }
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			number := "123456789"
			switch fault {
			case "missing original":
				submission.response = nil
			case "project":
				number = "987654321"
			case "initial canceled":
				cancel()
			}
			calls, base := 0, r.base
			sequence := []string{"operations/operation-example", "instances/1001", "disks/2001", "disks/2002", "instances/1001", "disks/2001", "disks/2002", "operations/operation-example"}
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if calls > len(sequence) || req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/zones/us-central1-a/"+sequence[calls-1] || len(req.URL.Query()) != 1 || req.Header.Get("X-Goog-User-Project") != host.Project {
					t.Fatal("resize bracket scope/order/retry")
				}
				fields, body, status := instanceOperationProjection, op, 200
				switch calls {
				case 2, 5:
					fields, body = googleInstanceHostAttachment.fields(), instance
				case 3, 6:
					fields, body = hostDiskProjection+",sizeGb,type", boot
				case 4, 7:
					fields, body = hostDiskProjection+",sizeGb,type", data
				}
				if req.URL.Query().Get("fields") != fields {
					t.Fatal("resize bracket projection")
				}
				if calls == 1 {
					if fault == "first denied" {
						status = 403
					}
					if fault == "first replaced" {
						body = strings.Replace(body, `"id":"3001"`, `"id":"3999"`, 1)
					}
				}
				if calls == 7 {
					if fault == "capacity" {
						body = strings.Replace(body, `"sizeGb":"200"`, `"sizeGb":"201"`, 1)
					}
					if fault == "disk replaced" {
						body = strings.Replace(body, `"id":"2002"`, `"id":"2999"`, 1)
					}
				}
				if calls == 8 {
					switch fault {
					case "last denied":
						status = 403
					case "last replaced":
						body = strings.Replace(body, `"id":"3001"`, `"id":"3999"`, 1)
					case "last changed":
						body = strings.Replace(body, submission.dispatchedAt.Add(4*time.Second).Format(time.RFC3339Nano), submission.dispatchedAt.Add(4500*time.Millisecond).Format(time.RFC3339Nano), 1)
					case "last malformed":
						body = `{`
					case "last canceled":
						cancel()
					case "last expired":
						at = until
					}
				}
				if status != 200 {
					body = `{"error":{"message":"sensitive detail"}}`
				}
				return inheritedRoleHTTPResponse(req, body, status), nil
			})
			before := len(providerCommandLog(t, sdk))
			got, err := c.observeResizedDisk(ctx, submission, host, HostDiskCapacity{20, "pd-balanced"}, HostDiskCapacity{200, "pd-ssd"}, number, until)
			wantCalls, retained := 8, true
			switch fault {
			case "missing original", "project", "initial canceled":
				wantCalls, retained = 0, false
			case "first denied", "first replaced":
				wantCalls, retained = 1, false
			case "capacity", "disk replaced":
				wantCalls = 7
			}
			if calls != wantCalls {
				t.Fatal("resize bracket count", calls, wantCalls)
			}
			if retained != bytes.Equal(got.operation, completed) {
				t.Fatal("original operation evidence retention")
			}
			if fault == "none" {
				if err != nil || !reflect.DeepEqual(got, legacy) || !got.capacity.Matches(host, HostDiskCapacity{20, "pd-balanced"}, HostDiskCapacity{200, "pd-ssd"}, at) {
					t.Fatal("complete resize evidence differs", err)
				}
			} else if err == nil || !got.observedAt.IsZero() || got.capacity != (HostDiskCapacityBinding{}) || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("unsafe resize evidence", err)
			}
			log := strings.Join(providerCommandLog(t, sdk)[before:], "\n")
			if strings.Contains(log, "compute ") {
				t.Fatal("legacy fallback or mutation")
			}
		})
	}
}
