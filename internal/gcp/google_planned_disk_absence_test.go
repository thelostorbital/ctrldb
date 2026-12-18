// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

func TestGooglePlannedDiskAbsence(t *testing.T) {
	old, sdk, request, _ := publicBootSourceClient(t)
	old.evidenceTTL = 30 * time.Second
	source, err := old.ObservePublicBootSource(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	plan := plannedSourceFixture(t, source)
	disk, err := plan.DiskRequest("boot-disk", fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	var body provisionedDiskBody
	if json.Unmarshal(disk.Body, &body) != nil {
		t.Fatal("fixture")
	}
	scriptResponse(t, sdk, "compute_disks_list", "[]", 0)
	legacy, err := old.ObservePlannedDiskAbsence(context.Background(), plan, "boot-disk")
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"none", "collision", "appears", "partial denied", "unreachable", "cycle", "malformed", "first denied", "identity drift", "cancel during read", "expires during read", "expired", "zero plan", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk := testReadClient(t, "valid", 30*time.Second)
			c.evidenceTTL = 30 * time.Second
			r, identityCalls := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", request.Account), identityProjectFixture, 200)
			base, calls := r.base, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			at := fixedClock()
			c.clock = func() time.Time { return at }
			current := plan
			switch fault {
			case "expired":
				at = at.Add(time.Hour)
			case "zero plan":
				current = provision.Plan{}
			case "canceled":
				cancel()
			}
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					if fault == "identity drift" && calls == 2 && req.URL.Host == "www.googleapis.com" {
						return inheritedRoleHTTPResponse(req, strings.ReplaceAll(identityUserFixture, "operator@", "foreign@"), 200), nil
					}
					return base.RoundTrip(req)
				}
				calls++
				q := req.URL.Query()
				wantToken := ""
				if calls%2 == 0 {
					wantToken = "next"
				}
				if req.Method != http.MethodGet || req.URL.Path != "/compute/v1/projects/example-project/aggregated/disks" || q.Get("pageToken") != wantToken || q.Get("fields") != googleDisksProjection || q.Get("includeAllScopes") != "true" || q.Get("maxResults") != "500" || q.Has("filter") || q.Has("returnPartialSuccess") || req.Header.Get("X-Goog-User-Project") != "example-project" {
					t.Fatal("incomplete or unbound inventory")
				}
				raw, status := diskPage(googleDiskItem(disk.Zone, "other-disk"), "next"), 200
				if calls%2 == 0 {
					region := "https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1"
					raw = `{"items":{"regions/us-central1":{"disks":[{"name":"` + body.Name + `","region":"` + region + `","selfLink":"` + region + `/disks/` + body.Name + `"}]}}}`
				}
				if fault == "first denied" {
					status = 403
				}
				if calls == 2 {
					switch fault {
					case "collision":
						raw = diskPage(googleDiskItem(disk.Zone, body.Name), "")
					case "partial denied":
						status = 403
					case "unreachable":
						raw = `{"unreachables":["zones/us-east1-b"]}`
					case "cycle":
						raw = `{"nextPageToken":"next"}`
					case "malformed":
						raw = `{`
					}
				}
				if calls == 4 {
					switch fault {
					case "appears":
						raw = diskPage(googleDiskItem(disk.Zone, body.Name), "")
					case "cancel during read":
						cancel()
					case "expires during read":
						at = at.Add(c.evidenceTTL)
					}
				}
				if status != 200 {
					raw = `{"error":{"message":"SYNTHETIC_SECRET_VALUE"}}`
				}
				return inheritedRoleHTTPResponse(req, raw, status), nil
			})
			c.googleIdentity = r
			c.reuseIdentities()
			proof, err := c.ObservePlannedDiskAbsence(ctx, current, "boot-disk")
			if fault == "none" {
				if err != nil || !bytes.Equal(proof.JSON(), legacy.JSON()) || !proof.FreshFor(plan, "boot-disk", fixedClock()) {
					t.Fatal("canonical absence changed", err)
				}
			} else if err == nil || len(proof.JSON()) != 0 || strings.Contains(err.Error(), "SYNTHETIC_SECRET_VALUE") {
				t.Fatal("unsafe absence", err)
			}
			want := 4
			switch fault {
			case "collision", "partial denied", "unreachable", "cycle", "malformed", "identity drift":
				want = 2
			case "first denied":
				want = 1
			case "expired", "zero plan", "canceled":
				want = 0
			}
			if calls != want {
				t.Fatal("missing pages, repeated observation or retry", calls)
			}
			if want == 0 && (*identityCalls != [3]int{} || len(commandLog(t, sdk)) != 0) {
				t.Fatal("invalid plan reached provider")
			}
			if strings.Contains(strings.Join(commandLog(t, sdk), "\n"), "compute disks list") {
				t.Fatal("legacy fallback")
			}
		})
	}
}

func TestGooglePlannedDiskAbsenceLegacyFreshness(t *testing.T) {
	c, sdk, r, _ := publicBootSourceClient(t)
	c.evidenceTTL = 30 * time.Second
	source, err := c.ObservePublicBootSource(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	plan := plannedSourceFixture(t, source)
	disk, err := plan.DiskRequest("boot-disk", fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	var body provisionedDiskBody
	if json.Unmarshal(disk.Body, &body) != nil {
		t.Fatal("fixture")
	}
	scriptResponseSequence(t, sdk, "compute_disks_list", "[]", "["+googleDiskItem(disk.Zone, body.Name)+"]")
	c.reuseIdentities()
	proof, err := c.ObservePlannedDiskAbsence(context.Background(), plan, "boot-disk")
	if err == nil || len(proof.JSON()) != 0 || strings.Count(strings.Join(commandLog(t, sdk), "\n"), "compute disks list") != 2 {
		t.Fatal("reused inventory concealed collision", err)
	}
}
