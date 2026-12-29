// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
)

func applicationConfiguration(t *testing.T, mutate func(map[string]any)) (config.ProvisioningConfiguration, error) {
	t.Helper()
	r, _ := requestFixture(t)
	var m map[string]any
	if err := json.Unmarshal(r.Configuration.Manifest().JSON(), &m); err != nil {
		t.Fatal(err)
	}
	mutate(m["spec"].(map[string]any)["access"].(map[string]any))
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := config.DecodeManifest(raw)
	if err != nil {
		return config.ProvisioningConfiguration{}, err
	}
	return config.ProvisioningConfigurationFromManifest(doc)
}
func TestApplicationFirewallExactPrivateServiceAccountScope(t *testing.T) {
	r, _ := requestFixture(t)
	plan, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	request, err := plan.ApplicationFirewallRequest(r.Now)
	if err != nil {
		t.Fatal(err)
	}
	var body applicationFirewallBody
	if err := json.Unmarshal(request.Body, &body); err != nil {
		t.Fatal(err)
	}
	if request.ResourceID != "application-firewall" || request.Project != r.Configuration.Project() || body.Name != r.Configuration.Instance()+"-app" || body.Direction != "INGRESS" || body.Disabled || len(body.SourceServiceAccounts) != 1 || body.SourceServiceAccounts[0] != "example-api@example-project.iam.gserviceaccount.com" || len(body.TargetServiceAccounts) != 1 || body.TargetServiceAccounts[0] != r.Configuration.HostServiceAccount() || len(body.Allowed) != 1 || body.Allowed[0].Protocol != "tcp" || len(body.Allowed[0].Ports) != 1 || body.Allowed[0].Ports[0] != "27017" || !body.LogConfig.Enable {
		t.Fatal("application firewall widened")
	}
	var raw map[string]any
	if err := json.Unmarshal(request.Body, &raw); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"sourceRanges", "sourceTags", "targetTags"} {
		if _, ok := raw[field]; ok {
			t.Fatal("unexpected source/target selector", field)
		}
	}
	request.Body[0] = 0
	request.DependsOn[0] = "foreign"
	again, err := plan.ApplicationFirewallRequest(r.Now)
	if err != nil || !json.Valid(again.Body) || again.DependsOn[0] != "network" {
		t.Fatal("mutable firewall review")
	}
	if _, err := plan.ApplicationFirewallRequest(r.Now.Add(time.Hour)); err == nil {
		t.Fatal("expired application review accepted")
	}
}
func TestApplicationFirewallRejectsWidenedOrUnmappedProfiles(t *testing.T) {
	for name, mutate := range map[string]func(map[string]any){
		"empty":            func(a map[string]any) { a["profiles"] = []any{} },
		"logging disabled": func(a map[string]any) { a["firewallLogging"].(map[string]any)["application"] = false },
		"root":             func(a map[string]any) { a["profiles"].([]any)[0].(map[string]any)["role"] = "root" },
		"system database":  func(a map[string]any) { a["profiles"].([]any)[0].(map[string]any)["databases"] = []string{"admin"} },
		"empty sources":    func(a map[string]any) { a["profiles"].([]any)[0].(map[string]any)["sources"] = []any{} },
		"CIDR union": func(a map[string]any) {
			a["profiles"].([]any)[0].(map[string]any)["sourceCidrs"] = []string{"10.20.0.0/24"}
		},
		"tag": func(a map[string]any) {
			a["profiles"].([]any)[0].(map[string]any)["sources"] = []any{map[string]any{"kind": "tag", "value": "application"}}
		},
		"foreign project": func(a map[string]any) {
			a["profiles"].([]any)[0].(map[string]any)["sources"] = []any{map[string]any{"kind": "service-account", "value": "example-api@other-project.iam.gserviceaccount.com"}}
		},
		"malformed identity": func(a map[string]any) {
			a["profiles"].([]any)[0].(map[string]any)["sources"] = []any{map[string]any{"kind": "service-account", "value": "*@example-project.iam.gserviceaccount.com"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := applicationConfiguration(t, mutate)
			if err != nil {
				return
			}
			if _, err := renderApplicationFirewall(cfg); err == nil {
				t.Fatal("unsafe profile rendered")
			}
		})
	}
}
func TestApplicationFirewallSavedIntegrityAndCompatibility(t *testing.T) {
	r, _ := requestFixture(t)
	plan, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	var wire planWire
	if err := json.Unmarshal(plan.JSON(), &wire); err != nil {
		t.Fatal(err)
	}
	wire.ApplicationFirewall.Body = json.RawMessage(`{"name":"wide","sourceRanges":["0.0.0.0/0"]}`)
	if _, err := Parse(rehashNetworkPlan(t, wire)); err == nil {
		t.Fatal("rehashed widened firewall accepted")
	}
	if err := json.Unmarshal(plan.JSON(), &wire); err != nil {
		t.Fatal(err)
	}
	wire.ApplicationFirewall = nil
	old := rehashNetworkPlan(t, wire)
	parsed, err := Parse(old)
	if err != nil || string(parsed.JSON()) != string(old) {
		t.Fatal("older plan changed", err)
	}
	if _, err := parsed.ApplicationFirewallRequest(r.Now); err == nil {
		t.Fatal("older plan gained application grant")
	}
}
func TestApplicationFirewallCombinesDeclaredProfilesDeterministically(t *testing.T) {
	cfg, err := applicationConfiguration(t, func(a map[string]any) {
		profiles := a["profiles"].([]any)
		original := profiles[0].(map[string]any)
		copy := map[string]any{}
		for k, v := range original {
			copy[k] = v
		}
		copy["name"] = "reporting"
		copy["role"] = "read"
		copy["sources"] = []any{map[string]any{"kind": "service-account", "value": "aaa-client@example-project.iam.gserviceaccount.com"}, map[string]any{"kind": "service-account", "value": "example-api@example-project.iam.gserviceaccount.com"}}
		a["profiles"] = append(profiles, copy)
	})
	if err != nil {
		t.Fatal(err)
	}
	request, err := renderApplicationFirewall(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var body applicationFirewallBody
	if err := json.Unmarshal(request.Body, &body); err != nil {
		t.Fatal(err)
	}
	if len(body.SourceServiceAccounts) != 2 || body.SourceServiceAccounts[0] != "aaa-client@example-project.iam.gserviceaccount.com" {
		t.Fatal("profile sources not stable distinct set")
	}
}
