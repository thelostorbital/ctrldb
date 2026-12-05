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

func TestGoogleProvisionedDiskRepeatedRead(t *testing.T) {
	var legacy []byte
	for _, native := range []bool{false, true} {
		for _, fault := range []string{"none", "late replacement", "late image", "late size", "late labels", "late attachment", "late representation", "late denied", "canceled", "invalid"} {
			t.Run(map[bool]string{false: "legacy", true: "google"}[native]+"/"+fault, func(t *testing.T) {
				request, id, raw := provisionedDiskFixture(t)
				second := raw
				changes := map[string][2]string{
					"late replacement":    {`"id":"2001"`, `"id":"2999"`},
					"late image":          {`"sourceImageId":"12345"`, `"sourceImageId":"12346"`},
					"late size":           {`"sizeGb":"20"`, `"sizeGb":"21"`},
					"late labels":         {`"ctrldb":"example"`, `"ctrldb":"foreign"`},
					"late attachment":     {`"status":"READY"`, `"status":"READY","users":["foreign"]`},
					"late representation": {"https://www.googleapis.com/compute/v1/", "https://compute.googleapis.com/compute/v1/"},
				}
				if pair, ok := changes[fault]; ok {
					second = strings.Replace(second, pair[0], pair[1], 1)
					if second == raw {
						t.Fatal("unchanged fixture")
					}
				}
				reader, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", "operator@example.invalid"), identityProjectFixture, 200)
				c, sdk := testReadClient(t, "valid", 30*time.Second)
				if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
					t.Fatal(err)
				}
				if native {
					c.googleIdentity = reader
				}
				c.reuseIdentities()
				calls, base := 0, reader.base
				reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.Host != "compute.googleapis.com" {
						return base.RoundTrip(req)
					}
					calls++
					if calls > 2 || req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/zones/us-central1-a/disks/2001" || req.URL.Query().Get("fields") != provisionedDiskProjection || len(req.URL.Query()) != 1 {
						t.Fatal("disk scope/retry")
					}
					body, status := raw, 200
					if calls == 2 {
						body = second
						if fault == "late denied" {
							body, status = `{"error":{"message":"sensitive detail"}}`, 403
						}
					}
					return inheritedRoleHTTPResponse(req, body, status), nil
				})
				scriptResponseSequence(t, sdk, "compute_disks_describe_2001", raw, second)
				if !native && fault == "late denied" {
					scriptResponse(t, sdk, "compute_disks_describe_2001.2", "sensitive detail", 23)
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if fault == "canceled" {
					cancel()
				}
				if fault == "invalid" {
					id.ID = "0"
				}
				before := len(commandLog(t, sdk))
				got, err := c.ObserveProvisionedDisk(ctx, "operator@example.invalid", request, id)
				if fault == "none" {
					if err != nil || !got.Matches("operator@example.invalid", request, id, fixedClock()) {
						t.Fatal("missing proof", err)
					}
					if !native {
						legacy = got.JSON()
					} else if !bytes.Equal(legacy, got.JSON()) {
						t.Fatal("canonical observation changed")
					}
				} else if err == nil || len(got.JSON()) != 0 || strings.Contains(err.Error(), "sensitive") {
					t.Fatal("unsafe proof", err)
				}
				want := 2
				if fault == "canceled" || fault == "invalid" {
					want = 0
				}
				if native && calls != want {
					t.Fatal("native freshness/admission", calls, want)
				}
				logs := commandLog(t, sdk)[before:]
				describes := 0
				for _, line := range logs {
					if strings.Contains(line, "disks describe") {
						describes++
					}
					if strings.Contains(line, " create ") || strings.Contains(line, " delete ") {
						t.Fatal("read mutated")
					}
				}
				if native && describes != 0 || !native && describes != want {
					t.Fatal("legacy fallback/freshness", describes, want)
				}
				if want == 0 && len(logs) != 0 {
					t.Fatal("invalid input dispatched")
				}
			})
		}
	}
}
