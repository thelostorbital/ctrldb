// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGoogleInstanceFirewallDependency(t *testing.T) {
	for _, native := range []bool{false, true} {
		for _, fault := range []string{"none", "ID", "source range", "ports", "target", "logging", "unknown", "duplicate", "malformed", "denied", "operation", "canceled"} {
			t.Run(map[bool]string{false: "legacy", true: "google"}[native]+"/"+fault, func(t *testing.T) {
				s, raw, op := originalFirewallFixture(t)
				second := string(raw)
				changes := map[string][2]string{"ID": {`"id":"7001"`, `"id":"7999"`}, "source range": {"35.235.240.0/20", "0.0.0.0/0"}, "ports": {`"ports":["22"]`, `"ports":[]`}, "target": {"example-host@example-project", "foreign-host@example-project"}, "logging": {`"enable":true`, `"enable":false`}}
				if pair, ok := changes[fault]; ok {
					second = strings.Replace(second, pair[0], pair[1], 1)
					if second == string(raw) {
						t.Fatal("unchanged fixture")
					}
				}
				switch fault {
				case "unknown":
					second = strings.TrimSuffix(second, "}") + `,"unexpected":true}`
				case "duplicate":
					second = strings.TrimSuffix(second, "}") + `,"id":"7001"}`
				case "malformed":
					second = `{`
				}
				r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", s.target.Account), identityProjectFixture, 200)
				base, calls := r.base, 0
				r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.Host != "compute.googleapis.com" {
						return base.RoundTrip(req)
					}
					calls++
					if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/global/firewalls/7001" || req.URL.Query().Get("fields") != provisionedFirewallFields || len(req.URL.Query()) != 1 || calls > 2 {
						t.Fatal("firewall scope or retries")
					}
					body, status := string(raw), 200
					if calls == 2 {
						body = second
						if fault == "denied" {
							body, status = `{"error":{"message":"sensitive detail"}}`, 403
						}
					}
					return inheritedRoleHTTPResponse(req, body, status), nil
				})
				c, sdk := testReadClient(t, "valid", 5*time.Second)
				if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
					t.Fatal(err)
				}
				if native {
					c.googleIdentity = r
				}
				c.reuseIdentities()
				scriptResponseSequence(t, sdk, "compute_firewall-rules_describe_7001", string(raw), second)
				if !native && fault == "denied" {
					scriptResponse(t, sdk, "compute_firewall-rules_describe_7001.2", "denied", 23)
				}
				p := &approvedPrivateNetwork{owner: &approvedDeploymentOwnership{store: &deploymentLockStore{read: c}}, firewallSubmission: s, firewallOperation: op}
				common := commandContext{account: s.target.Account, project: s.target.Project, projectNumber: "123456789"}
				var original networkSubmissionWire
				if json.Unmarshal(op, &original) != nil {
					t.Fatal("operation fixture")
				}
				want, err := matchProvisionedFirewall(raw, s, original)
				if err != nil {
					t.Fatal(err)
				}
				first, err := p.instanceFirewallDependency(context.Background(), common)
				if err != nil || !bytes.Equal(first, want) {
					t.Fatal("canonical dependency", err)
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if fault == "canceled" {
					cancel()
				}
				if fault == "operation" {
					p.firewallOperation = []byte(`{`)
				}
				last, err := p.instanceFirewallDependency(ctx, common)
				if (err == nil) != (fault == "none") || err != nil && (len(last) != 0 || strings.Contains(err.Error(), "sensitive")) {
					t.Fatal("unsafe dependency decision", err)
				}
				if fault == "none" && !bytes.Equal(last, want) {
					t.Fatal("canonical proof changed")
				}
				count := 2
				if fault == "canceled" {
					count = 1
				}
				log := strings.Join(providerCommandLog(t, sdk), "\n")
				if native {
					if calls != count || strings.Contains(log, "compute firewall-rules describe") {
						t.Fatal("native freshness or fallback", calls)
					}
				} else if strings.Count(log, "compute firewall-rules describe 7001") != count {
					t.Fatal("legacy freshness")
				}
			})
		}
	}
}
