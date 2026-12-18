// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func TestIdentityReviewExactKeylessPairAndLegacy(t *testing.T) {
	r, _ := requestFixture(t)
	p, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	requests, err := p.IdentityRequests(r.Now)
	if err != nil || len(requests) != 2 {
		t.Fatal(err)
	}
	var original planWire
	if json.Unmarshal(p.JSON(), &original) != nil {
		t.Fatal("plan")
	}
	for i, kind := range []string{"host-identity", "transfer-identity"} {
		v := requests[i]
		var b identityCreationBody
		if v.ResourceID != kind || v.Collection != "serviceAccounts" || v.Project != r.Configuration.Project() || v.Region != "" || len(v.DependsOn) != 0 || len(v.IndirectResources) != 2 || json.Unmarshal(v.Body, &b) != nil || b.ServiceAccount.DisplayName != "CtrlDB "+kind || b.ServiceAccount.Description != original.NetworkOwnership {
			t.Fatal("identity scope")
		}
		if i == 0 && b.AccountID+"@"+v.Project+".iam.gserviceaccount.com" != r.Configuration.HostServiceAccount() {
			t.Fatal("wrong host identity")
		}
	}
	if bytes.Equal(requests[0].Body, requests[1].Body) {
		t.Fatal("shared host/DR identity")
	}
	requests[0].Body[0] = '!'
	again, err := p.IdentityRequests(r.Now)
	if err != nil || !json.Valid(again[0].Body) {
		t.Fatal("aliased plan")
	}
	if _, err := p.IdentityRequests(r.Now.Add(time.Hour)); err == nil {
		t.Fatal("expired review")
	}
	for _, fault := range []string{"changed account", "partial", "legacy"} {
		t.Run(fault, func(t *testing.T) {
			var w planWire
			_ = json.Unmarshal(p.JSON(), &w)
			switch fault {
			case "changed account":
				var b identityCreationBody
				_ = json.Unmarshal(w.IdentityRequests[0].Body, &b)
				b.AccountID = "foreign-account"
				w.IdentityRequests[0].Body, _ = json.Marshal(b)
			case "partial":
				w.IdentityRequests = w.IdentityRequests[:1]
			case "legacy":
				w.IdentityRequests = nil
			}
			raw := rehashNetworkPlan(t, w)
			parsed, err := Parse(raw)
			if fault != "legacy" {
				if err == nil {
					t.Fatal("rehashed identity change accepted")
				}
				return
			}
			if err != nil || !bytes.Equal(parsed.JSON(), raw) {
				t.Fatal("legacy review changed", err)
			}
			if _, err := parsed.IdentityRequests(r.Now); err == nil {
				t.Fatal("legacy granted creation")
			}
		})
	}
}
