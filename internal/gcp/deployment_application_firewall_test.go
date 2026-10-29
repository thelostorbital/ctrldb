// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

// appFirewallProvider simulates Compute as observed and logs every call so
// tests can prove absence-before-insert, one dispatch and no retries.
type appFirewallProvider struct {
	now                 time.Time
	existing            bool
	rule                map[string]any
	doneAfter, opReads  int
	opError, failInsert bool
	widen               func(map[string]any)
	log                 []string
}

func (m *appFirewallProvider) ops() applicationFirewallOperations {
	return applicationFirewallOperations{
		now: func() time.Time { return m.now },
		wait: func(_ context.Context, d time.Duration) error {
			m.log = append(m.log, "wait")
			m.now = m.now.Add(d)
			return nil
		},
		stage: func(string) {},
		absence: func(string) ([]byte, error) {
			m.log = append(m.log, "read:firewall-rules:list")
			if m.existing {
				return []byte(`[{"id":"1","name":"x"}]`), nil
			}
			return []byte(`[]`), nil
		},
		read: func(label string, arguments ...string) ([]byte, error) {
			m.log = append(m.log, "read:"+arguments[1]+":"+arguments[2])
			if m.rule == nil {
				return nil, errors.New("not found")
			}
			if m.widen != nil {
				m.widen(m.rule)
			}
			return json.Marshal(m.rule)
		},
		operation: func(name string) ([]byte, error) {
			m.log = append(m.log, "read:operations:describe")
			m.opReads++
			op := map[string]any{"name": name, "status": "RUNNING"}
			if m.opReads >= m.doneAfter {
				op["status"] = "DONE"
			}
			if m.opError {
				op["error"] = map[string]any{"errors": []any{map[string]any{"code": "QUOTA"}}}
			}
			return json.Marshal(op)
		},
		insert: func(body []byte) ([]byte, error) {
			m.log = append(m.log, "insert")
			if m.failInsert {
				return nil, errors.New("synthetic uncertain outcome")
			}
			_ = json.Unmarshal(body, &m.rule)
			m.rule["network"] = "https://www.googleapis.com/compute/v1/" + m.rule["network"].(string)
			delete(m.rule, "disabled")
			m.rule["id"] = "7001000000000000001"
			return []byte(`{"name":"operation-1","targetId":"7001000000000000001","targetLink":"https://www.googleapis.com/compute/v1/projects/example-project/global/firewalls/` + m.rule["name"].(string) + `"}`), nil
		},
	}
}

func applicationFirewallFixture(t *testing.T) (applicationFirewallBody, host.AccessConfiguration, string) {
	t.Helper()
	c, _ := monitoringStageConfiguration(t)
	access, err := host.RenderProvisionedAccess(c)
	if err != nil {
		t.Fatal(err)
	}
	var body applicationFirewallBody
	body.Name, body.Network, body.Direction, body.Priority = "ctrldb-staging-app", "projects/example-project/global/networks/ctrldb-staging", "INGRESS", 1000
	for _, member := range access.CAReaders() {
		body.SourceServiceAccounts = append(body.SourceServiceAccounts, strings.TrimPrefix(member, "serviceAccount:"))
	}
	slices.Sort(body.SourceServiceAccounts)
	body.TargetServiceAccounts = []string{c.HostServiceAccount()}
	body.Allowed = append(body.Allowed, struct {
		Protocol string   `json:"IPProtocol"`
		Ports    []string `json:"ports"`
	}{"tcp", []string{"27017"}})
	body.LogConfig.Enable = true
	return body, access, c.HostServiceAccount()
}

func TestApplicationFirewallChecksAbsenceInsertsOnceAndReadsBackTwice(t *testing.T) {
	body, _, _ := applicationFirewallFixture(t)
	m := &appFirewallProvider{now: time.Date(2026, 10, 7, 2, 0, 0, 0, time.UTC), doneAfter: 3}
	got, err := installApplicationFirewall(context.Background(), m.ops(), body, "example-project")
	if err != nil {
		t.Fatal(err, m.log)
	}
	order := strings.Join(m.log, ",")
	if !strings.HasPrefix(order, "read:firewall-rules:list,insert,") || strings.Count(order, "insert") != 1 || strings.Count(order, "wait") != 2 || !strings.HasSuffix(order, "read:firewall-rules:describe,read:firewall-rules:describe") {
		t.Fatal(order)
	}
	if got.Schema != "DeploymentApplicationFirewallV1" || got.ID != "7001000000000000001" || got.Operation != "operation-1" || got.Name != body.Name || !strings.Contains(string(got.Readback), `"sourceServiceAccounts"`) {
		t.Fatalf("%+v", got)
	}
}

func TestApplicationFirewallRefusesWithoutRetry(t *testing.T) {
	cases := map[string]struct {
		setup   func(*appFirewallProvider)
		inserts int
	}{
		"existing rule":     {func(m *appFirewallProvider) { m.existing = true }, 0},
		"uncertain insert":  {func(m *appFirewallProvider) { m.failInsert = true }, 1},
		"operation error":   {func(m *appFirewallProvider) { m.opError = true }, 1},
		"operation timeout": {func(m *appFirewallProvider) { m.doneAfter = 1000 }, 1},
		"source range": {func(m *appFirewallProvider) {
			m.widen = func(r map[string]any) { r["sourceRanges"] = []string{"0.0.0.0/0"} }
		}, 1},
		"extra source": {func(m *appFirewallProvider) {
			m.widen = func(r map[string]any) {
				r["sourceServiceAccounts"] = []string{"other@example-project.iam.gserviceaccount.com"}
			}
		}, 1},
		"logging off": {func(m *appFirewallProvider) {
			m.widen = func(r map[string]any) { r["logConfig"] = map[string]any{"enable": false} }
		}, 1},
		"replaced rule": {func(m *appFirewallProvider) { m.widen = func(r map[string]any) { r["id"] = "7001000000000000002" } }, 1},
		"target tag":    {func(m *appFirewallProvider) { m.widen = func(r map[string]any) { r["targetTags"] = []string{"db"} } }, 1},
		"port drift": {func(m *appFirewallProvider) {
			m.widen = func(r map[string]any) {
				r["allowed"] = []any{map[string]any{"IPProtocol": "tcp", "ports": []string{"27017-27019"}}}
			}
		}, 1},
		"unstable readback": {func(m *appFirewallProvider) {
			reads := 0
			m.widen = func(r map[string]any) {
				if reads++; reads == 2 {
					r["network"] = strings.Replace(r["network"].(string), "www.googleapis.com", "compute.googleapis.com", 1)
				}
			}
		}, 1},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			body, _, _ := applicationFirewallFixture(t)
			m := &appFirewallProvider{now: time.Date(2026, 10, 7, 2, 0, 0, 0, time.UTC), doneAfter: 1}
			tc.setup(m)
			if _, err := installApplicationFirewall(context.Background(), m.ops(), body, "example-project"); !errors.Is(err, errApplicationFirewall) {
				t.Fatal(err, m.log)
			}
			if got := strings.Count(strings.Join(m.log, ","), "insert"); got != tc.inserts {
				t.Fatal(got, m.log)
			}
		})
	}
}

func TestApplicationFirewallBindsToAccessAndHostIdentity(t *testing.T) {
	body, access, hostEmail := applicationFirewallFixture(t)
	if err := applicationFirewallMatchesAccess(body, access, hostEmail, "example-project", "ctrldb-staging"); err != nil {
		t.Fatal(err)
	}
	extra := body
	extra.SourceServiceAccounts = append(slices.Clone(body.SourceServiceAccounts), "other@example-project.iam.gserviceaccount.com")
	missing := body
	missing.SourceServiceAccounts = body.SourceServiceAccounts[:len(body.SourceServiceAccounts)-1]
	for name, check := range map[string]func() error{
		"extra source": func() error {
			return applicationFirewallMatchesAccess(extra, access, hostEmail, "example-project", "ctrldb-staging")
		},
		"missing source": func() error {
			return applicationFirewallMatchesAccess(missing, access, hostEmail, "example-project", "ctrldb-staging")
		},
		"foreign target": func() error {
			return applicationFirewallMatchesAccess(body, access, "other@example-project.iam.gserviceaccount.com", "example-project", "ctrldb-staging")
		},
		"unknown host": func() error {
			return applicationFirewallMatchesAccess(body, access, "", "example-project", "ctrldb-staging")
		},
		"foreign network": func() error {
			return applicationFirewallMatchesAccess(body, access, hostEmail, "example-project", "default")
		},
	} {
		if err := check(); !errors.Is(err, errApplicationFirewall) {
			t.Fatal(name, err)
		}
	}
}

func TestApplicationFirewallTargetIsClosed(t *testing.T) {
	body, _, _ := applicationFirewallFixture(t)
	encode := func(b applicationFirewallBody) json.RawMessage {
		raw, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	valid := sdkApplicationFirewallTarget{Account: "operator@example.com", Project: "example-project", RequestID: "0f8fad5b-d9cb-469f-a165-70867728950e", NetworkID: "6002000000000000002", Body: encode(body)}
	if !valid.valid() {
		t.Fatal("reviewed rule refused")
	}
	mutations := map[string]func(*applicationFirewallBody){
		"egress":     func(b *applicationFirewallBody) { b.Direction = "EGRESS" },
		"disabled":   func(b *applicationFirewallBody) { b.Disabled = true },
		"no logging": func(b *applicationFirewallBody) { b.LogConfig.Enable = false },
		"other port": func(b *applicationFirewallBody) { b.Allowed[0].Ports = []string{"22"} },
		"udp":        func(b *applicationFirewallBody) { b.Allowed[0].Protocol = "udp" },
		"no sources": func(b *applicationFirewallBody) { b.SourceServiceAccounts = nil },
		"self source": func(b *applicationFirewallBody) {
			b.SourceServiceAccounts = append(b.SourceServiceAccounts, b.TargetServiceAccounts[0])
		},
		"foreign sa": func(b *applicationFirewallBody) {
			b.SourceServiceAccounts = []string{"app@other-project.iam.gserviceaccount.com"}
		},
		"two targets": func(b *applicationFirewallBody) {
			b.TargetServiceAccounts = append(b.TargetServiceAccounts, b.SourceServiceAccounts[0])
		},
		"other net": func(b *applicationFirewallBody) { b.Network = "projects/other-project/global/networks/x" },
		"priority":  func(b *applicationFirewallBody) { b.Priority = 0 },
	}
	for name, mutate := range mutations {
		b := body
		b.SourceServiceAccounts = slices.Clone(body.SourceServiceAccounts)
		b.TargetServiceAccounts = slices.Clone(body.TargetServiceAccounts)
		b.Allowed = append(b.Allowed[:0:0], body.Allowed...)
		b.Allowed[0].Ports = slices.Clone(body.Allowed[0].Ports)
		mutate(&b)
		target := valid
		target.Body = encode(b)
		if target.valid() {
			t.Fatal(name, "accepted")
		}
	}
	for name, target := range map[string]sdkApplicationFirewallTarget{
		"non-canonical": {valid.Account, valid.Project, valid.RequestID, valid.NetworkID, json.RawMessage(" " + string(valid.Body))},
		"network name":  {valid.Account, valid.Project, valid.RequestID, "ctrldb-staging", valid.Body},
		"request id":    {valid.Account, valid.Project, "retry", valid.NetworkID, valid.Body},
	} {
		if target.valid() {
			t.Fatal(name, "accepted")
		}
	}
}
