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
)

func TestGoogleGrowthRouterPreservesInventory(t *testing.T) {
	dir, approval, now := growthSourceFixture(t)
	source, err := readDiskGrowthSource(dir, approval.Scope().OperationID, now)
	if err != nil {
		t.Fatal(err)
	}
	target := growthOriginalRouterRecords(t, source)
	if _, err := source.originalRouter(); err != nil {
		t.Fatal(err)
	}
	ips := growthSourceJSON(t, map[string]any{"result": []any{map[string]any{"natName": target.natName, "natIpInfoMappings": []any{map[string]string{"natIp": "203.0.113.11", "usage": "IN_USE", "mode": "AUTO"}, map[string]string{"natIp": "203.0.113.12", "usage": "UNUSED", "mode": "AUTO"}}}}})
	for _, fault := range []string{"none", "late id", "late profile", "denied", "late project", "project before", "expired", "canceled", "source changed", "legacy late id", "late NAT IP", "late NAT denied", "foreign NAT", "private IP", "legacy late NAT"} {
		t.Run(fault, func(t *testing.T) {
			s := *source
			s.files = map[string][]byte{}
			for k, v := range source.files {
				s.files[k] = bytes.Clone(v)
			}
			c, sdk, _ := hostDiskReadFixture(t)
			at := now
			c.clock = func() time.Time { return at }
			c.evidenceTTL = time.Minute
			installIdentitySnapshotSDK(t, c, sdk, "none")
			runtime, err := discoverSDKRuntime(context.Background(), c.boundary, c.identitySnapshotRequest())
			if err != nil {
				t.Fatal(err)
			}
			scriptResponse(t, sdk, "compute_routers_describe_"+target.submission.routerID, string(target.router), 0)
			scriptResponse(t, sdk, "compute_routers_get-nat-ip-info_"+target.submission.routerID, string(ips), 0)
			var legacy diskGrowthNAT
			if fault == "none" {
				legacy, err = c.readDiskGrowthNAT(context.Background(), runtime, &s)
				if err != nil {
					t.Fatal("legacy reference", err)
				}
			}
			user, _ := json.Marshal(map[string]any{"email": s.inputs.Account, "verified_email": true})
			project, _ := json.Marshal(map[string]any{"projectId": s.inputs.Project, "projectNumber": s.number, "lifecycleState": "ACTIVE"})
			r, _ := identityReaderFixture(t, string(user), string(project), 200)
			base, calls, projects, natCalls := r.base, 0, 0, 0
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "cloudresourcemanager.googleapis.com" {
					projects++
					if fault == "project before" || fault == "late project" && projects == 3 {
						return inheritedRoleHTTPResponse(req, strings.ReplaceAll(string(project), s.number, "987654321"), 200), nil
					}
				}
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if strings.HasSuffix(req.URL.Path, "/getNatIpInfo") {
					natCalls++
					if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/"+s.inputs.Project+"/regions/"+target.submission.target.Region+"/routers/"+target.submission.routerID+"/getNatIpInfo" || req.URL.RawQuery != "" || req.Header.Get("X-Goog-User-Project") != s.inputs.Project {
						t.Fatal("unbound growth NAT read")
					}
					body, status := string(ips), 200
					if natCalls == 2 && fault == "late NAT IP" {
						body = strings.ReplaceAll(body, "203.0.113.12", "203.0.113.13")
					}
					if natCalls == 2 && fault == "late NAT denied" {
						body, status = `{"error":{"message":"SYNTHETIC_SECRET"}}`, 403
					}
					if fault == "foreign NAT" {
						body = strings.ReplaceAll(body, target.natName, "foreign-nat")
					}
					if fault == "private IP" {
						body = strings.ReplaceAll(body, "203.0.113.12", "10.0.0.1")
					}
					return inheritedRoleHTTPResponse(req, body, status), nil
				}
				calls++
				if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/"+s.inputs.Project+"/regions/"+target.submission.target.Region+"/routers/"+target.submission.routerID || req.URL.Query().Get("fields") != googleOriginalRouterFields || len(req.URL.Query()) != 1 || req.Header.Get("X-Goog-User-Project") != s.inputs.Project {
					t.Fatal("unbound growth router read")
				}
				body, status := string(target.router), 200
				if calls == 2 {
					switch fault {
					case "late id":
						body = strings.Replace(body, `"id":"4001"`, `"id":"4999"`, 1)
					case "late profile":
						body = strings.ReplaceAll(body, "AUTO_ONLY", "MANUAL_ONLY")
					case "denied":
						body, status = `{"error":{"message":"SYNTHETIC_SECRET"}}`, 403
					case "expired":
						at = now.Add(time.Minute)
					}
				}
				return inheritedRoleHTTPResponse(req, body, status), nil
			})
			c.googleIdentity = r
			c.reuseIdentities()
			if fault == "canceled" {
				cancel()
			}
			if fault == "source changed" {
				for k := range s.files {
					if strings.HasSuffix(k, "-router.verified.json") {
						s.files[k] = []byte("tampered")
					}
				}
			}
			if fault == "legacy late id" {
				c.googleIdentity = nil
				scriptResponseSequence(t, sdk, "compute_routers_describe_"+target.submission.routerID, string(target.router), strings.Replace(string(target.router), `"id":"4001"`, `"id":"4999"`, 1))
			}
			if fault == "legacy late NAT" {
				c.googleIdentity = nil
				scriptResponseSequence(t, sdk, "compute_routers_get-nat-ip-info_"+target.submission.routerID, string(ips), strings.ReplaceAll(string(ips), "203.0.113.12", "203.0.113.13"))
			}
			before := len(commandLog(t, sdk))
			got, err := c.readDiskGrowthNAT(ctx, runtime, &s)
			if fault == "none" {
				if err != nil || !bytes.Equal(got.JSON(), legacy.JSON()) || got.externalIPs != 2 || !got.coveredBy(&s, 2, now) || got.coveredBy(&s, 1, now) {
					t.Fatal("growth cost inventory changed", err)
				}
			} else if err == nil || len(got.JSON()) != 0 || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("unsafe growth evidence", fault, err)
			}
			want := 2
			if fault == "late project" || fault == "foreign NAT" || fault == "private IP" {
				want = 1
			}
			if fault == "project before" || fault == "canceled" || fault == "source changed" || fault == "legacy late id" || fault == "legacy late NAT" {
				want = 0
			}
			wantNAT := 2
			if fault == "late id" || fault == "late profile" || fault == "denied" || fault == "expired" || fault == "foreign NAT" || fault == "private IP" {
				wantNAT = 1
			}
			if fault == "late project" || fault == "project before" || fault == "canceled" || fault == "source changed" || fault == "legacy late id" || fault == "legacy late NAT" {
				wantNAT = 0
			}
			if natCalls != wantNAT {
				t.Fatal("NAT reused/retried", natCalls, wantNAT)
			}
			if calls != want {
				t.Fatal("router reused/retried", calls, want)
			}
			log := strings.Join(commandLog(t, sdk)[before:], "\n")
			if fault != "legacy late id" && fault != "legacy late NAT" && (strings.Contains(log, "compute routers describe ") || strings.Contains(log, "compute routers get-nat-ip-info ")) {
				t.Fatal("legacy router fallback")
			}
			for _, verb := range []string{" create ", " delete ", " resize ", " update "} {
				if strings.Contains(log, verb) {
					t.Fatal("read acquired mutation")
				}
			}
			if (fault == "source changed" || fault == "canceled") && (projects != 0 || log != "") {
				t.Fatal("read before source admission")
			}
		})
	}
}
