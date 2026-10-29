// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestGoogleApplicationFirewallReadback(t *testing.T) {
	body, _, _ := applicationFirewallFixture(t)
	for _, fault := range []string{"none", "all native", "legacy", "existing", "uncertain insert", "operation error", "first denied", "denied", "absent", "quota", "transient", "id", "name", "network", "source range", "source account", "target account", "target tag", "logging", "port", "disabled", "priority", "unstable", "malformed", "oversized", "canceled", "deadline", "project", "invalid name"} {
		t.Run(fault, func(t *testing.T) {
			m := &appFirewallProvider{now: fixedClock(), doneAfter: 2}
			m.existing = fault == "existing"
			m.failInsert = fault == "uncertain insert"
			m.opError = fault == "operation error"
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			c, _, sdk := googleSnapshotClientFixture(t, r)
			c.reuseIdentities()
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			if fault == "project" {
				common.projectNumber = "987654321"
			}
			if fault == "deadline" {
				c.commandTimeout = 100 * time.Millisecond
			}
			if fault == "legacy" {
				c.googleIdentity = nil
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			reads, otherReads, base := 0, 0, r.base
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				if fault == "all native" && req.URL.Path != "/compute/v1/projects/example-project/global/firewalls/"+body.Name {
					otherReads++
					switch req.URL.Path {
					case "/compute/v1/projects/example-project/global/firewalls":
						if otherReads != 1 || req.Method != "GET" || req.URL.Query().Get("fields") != googleNamedFirewallApplicationAbsence.fields() {
							t.Fatal("absence order")
						}
						return inheritedRoleHTTPResponse(req, `{}`, 200), nil
					case "/compute/v1/projects/example-project/global/operations/operation-1":
						if otherReads < 2 || otherReads > 3 || req.Method != "GET" || req.URL.Query().Get("fields") != "name,status,error" {
							t.Fatal("operation order")
						}
						status := "RUNNING"
						if otherReads == 3 {
							status = "DONE"
						}
						return inheritedRoleHTTPResponse(req, `{"name":"operation-1","status":"`+status+`"}`, 200), nil
					default:
						t.Fatal("unexpected native path")
					}
				}
				reads++
				if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/example-project/global/firewalls/"+body.Name || req.URL.Query().Get("fields") != applicationFirewallReadbackFields || len(req.URL.Query()) != 1 || req.Header.Get("X-Goog-User-Project") != "example-project" || reads > 2 {
					t.Fatal("readback scope/selector/retry")
				}
				if fault == "all native" && otherReads != 3 {
					t.Fatal("readback preceded operation completion")
				}
				status := 200
				if reads == 1 && fault == "first denied" {
					status = 403
				}
				if reads == 2 {
					switch fault {
					case "denied":
						status = 403
					case "absent":
						status = 404
					case "quota":
						status = 429
					case "transient":
						status = 503
					case "id":
						m.rule["id"] = "7001000000000000002"
					case "name":
						m.rule["name"] = "replacement-rule"
					case "network":
						m.rule["network"] = "https://www.googleapis.com/compute/v1/projects/foreign-project/global/networks/foreign"
					case "source range":
						m.rule["sourceRanges"] = []string{"0.0.0.0/0"}
					case "source account":
						m.rule["sourceServiceAccounts"] = []string{"foreign@example-project.iam.gserviceaccount.com"}
					case "target account":
						m.rule["targetServiceAccounts"] = []string{"foreign@example-project.iam.gserviceaccount.com"}
					case "target tag":
						m.rule["targetTags"] = []string{"db"}
					case "logging":
						m.rule["logConfig"] = map[string]any{"enable": false}
					case "port":
						m.rule["allowed"] = []any{map[string]any{"IPProtocol": "tcp", "ports": []string{"1-65535"}}}
					case "disabled":
						m.rule["disabled"] = true
					case "priority":
						m.rule["priority"] = 1
					case "unstable":
						m.rule["network"] = strings.Replace(m.rule["network"].(string), "www.googleapis.com", "compute.googleapis.com", 1)
					case "canceled":
						cancel()
					case "deadline":
						<-req.Context().Done()
						return nil, req.Context().Err()
					}
				}
				raw, _ := json.Marshal(m.rule)
				if reads == 2 && fault == "malformed" {
					raw = []byte(`{`)
				}
				if reads == 2 && fault == "oversized" {
					raw = []byte(strings.Repeat("x", int(readStdoutLimit)+1))
				}
				if status != 200 {
					raw = []byte(`{"error":{"message":"sensitive detail"}}`)
				}
				return inheritedRoleHTTPResponse(req, string(raw), status), nil
			})
			ops := m.ops()
			if fault == "all native" {
				ops.absence = func(name string) ([]byte, error) {
					m.log = append(m.log, "read:firewall-rules:list")
					return c.readApplicationFirewallAbsence(ctx, common, name)
				}
				ops.operation = func(name string) ([]byte, error) {
					m.log = append(m.log, "read:operations:describe")
					return c.readApplicationFirewallOperation(ctx, common, name)
				}
			}
			ops.readback = func(name string) ([]byte, error) {
				m.log = append(m.log, "read:firewall-rules:describe")
				if fault == "invalid name" {
					name = "../foreign"
				}
				if fault == "legacy" {
					raw, _ := json.Marshal(m.rule)
					scriptResponse(t, sdk, "compute_firewall-rules_describe_"+name, string(raw), 0)
				}
				return c.readApplicationFirewall(ctx, common, name)
			}
			got, err := installApplicationFirewall(ctx, ops, body, "example-project")
			success := fault == "none" || fault == "all native" || fault == "legacy"
			if success {
				baseline := &appFirewallProvider{now: fixedClock(), doneAfter: 2}
				want, e := installApplicationFirewall(context.Background(), baseline.ops(), body, "example-project")
				if err != nil || e != nil || !reflect.DeepEqual(got, want) {
					t.Fatal("canonical readback changed", err, e)
				}
			} else if err == nil || !reflect.DeepEqual(got, DeploymentApplicationFirewall{}) || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("unsafe readback result", err)
			}
			want := 2
			switch fault {
			case "legacy", "existing", "uncertain insert", "operation error", "project", "invalid name":
				want = 0
			case "first denied":
				want = 1
			}
			if reads != want {
				t.Fatal("readback retry/reuse", reads, want)
			}
			log := strings.Join(m.log, ",")
			inserts := 1
			if fault == "existing" {
				inserts = 0
			}
			if strings.Count(log, "insert") != inserts || !strings.HasPrefix(log, "read:firewall-rules:list") {
				t.Fatal("insertion ordering changed", log)
			}
			commands := strings.Join(providerCommandLog(t, sdk), "\n")
			if fault == "legacy" {
				if strings.Count(commands, "firewall-rules describe "+body.Name) != 2 || !strings.Contains(commands, "--format=json("+applicationFirewallReadbackFields+")") {
					t.Fatal("legacy readback scope/freshness")
				}
			} else if strings.Contains(commands, "compute ") {
				t.Fatal("legacy fallback")
			}
		})
	}
}

func TestGoogleApplicationFirewallReadbackCapability(t *testing.T) {
	identity := googleIdentityTarget{"operator@example.com", "example-project", "123456789"}
	for _, fault := range []string{"method", "path", "host", "query", "canceled", "mixed", "numeric in name", "name in numeric", "invalid kind"} {
		t.Run(fault, func(t *testing.T) {
			target := googleOriginalFirewallTarget{Identity: identity, Name: "example-firewall", Kind: googleFirewallApplicationReadback}
			switch fault {
			case "mixed":
				target.ID = "7001"
			case "numeric in name":
				target.Name = "7001"
			case "name in numeric":
				target.ID = "example-firewall"
				target.Name = ""
				target.Kind = googleFirewallAdministrativeReadback
			case "invalid kind":
				target.Kind = googleFirewallReadbackKind(255)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, "GET", "https://compute.googleapis.com/compute/v1/projects/example-project/global/firewalls/example-firewall", nil)
			switch fault {
			case "method":
				req.Method = "DELETE"
			case "path":
				req.URL.Path += "-other"
			case "host":
				req.URL.Host = "foreign.example"
			case "query":
				req.URL.RawQuery = "fields=*"
			case "canceled":
				cancel()
			}
			tr := &googleOriginalFirewallHTTP{target: target, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unsafe request dispatched"); return nil, nil })}
			if _, err := tr.RoundTrip(req); err == nil {
				t.Fatal("unsafe selector/capability")
			}
		})
	}
}
