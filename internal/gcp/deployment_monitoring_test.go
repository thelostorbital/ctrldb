// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// monitoringProvider simulates the Monitoring API as observed: created
// descriptors become listable only after a delay, responses omit proto3 zero
// values, and every mutation is recorded so tests can prove nothing retried.
type monitoringProvider struct {
	now         time.Time
	descriptors map[string]metricDescriptorProjection
	pending     map[string]int
	heartbeatAt time.Time
	channels    []monitoringChannel
	policies    []map[string]any
	inserts     []string
	fail        string
	alterFilter bool
}

func newMonitoringProvider() *monitoringProvider {
	return &monitoringProvider{now: time.Date(2026, 10, 6, 21, 0, 0, 0, time.UTC), descriptors: map[string]metricDescriptorProjection{}, pending: map[string]int{}}
}

func dropZero(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, value := range x {
			if !jsonZero(value) {
				out[k] = dropZero(value)
			}
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i := range x {
			out[i] = dropZero(x[i])
		}
		return out
	}
	return v
}

func (m *monitoringProvider) ops() monitoringOperations {
	return monitoringOperations{
		now: func() time.Time { return m.now },
		wait: func(_ context.Context, d time.Duration) error {
			m.now = m.now.Add(d)
			return nil
		},
		stage: func(string) {},
		published: func() (monitoringPublication, error) {
			out := monitoringPublication{descriptors: map[string]metricDescriptorProjection{}}
			for k, v := range m.descriptors {
				if m.pending[k] > 0 {
					m.pending[k]--
					continue
				}
				out.descriptors[k] = v
			}
			if !m.heartbeatAt.IsZero() && !m.now.Before(m.heartbeatAt) {
				out.heartbeat = m.heartbeatAt
			}
			return out, nil
		},
		channels: func() ([]monitoringChannel, error) { return append([]monitoringChannel(nil), m.channels...), nil },
		policies: func() ([]map[string]any, error) {
			out := []map[string]any{}
			for _, p := range m.policies {
				raw, _ := json.Marshal(p)
				var copied map[string]any
				_ = json.Unmarshal(raw, &copied)
				out = append(out, copied)
			}
			return out, nil
		},
		insert: func(kind, name string, body []byte) ([]byte, error) {
			m.inserts = append(m.inserts, kind+":"+name)
			if m.fail == name {
				return nil, errors.New("synthetic uncertain outcome")
			}
			var request map[string]any
			if json.Unmarshal(body, &request) != nil {
				return nil, errors.New("invalid body")
			}
			switch kind {
			case "metric-descriptor":
				var d metricDescriptorProjection
				_ = json.Unmarshal(body, &d)
				m.descriptors[d.Type], m.pending[d.Type] = d, 1
				request["name"] = "projects/example-project/metricDescriptors/" + d.Type
			case "alert-channel":
				request["name"] = fmt.Sprintf("projects/example-project/notificationChannels/%d", 500+len(m.channels))
				labels := request["labels"].(map[string]any)
				m.channels = append(m.channels, monitoringChannel{name: request["name"].(string), kind: "email", email: labels["email_address"].(string), enabled: true, enabledKnown: true})
			case "alert-policy":
				request["name"] = fmt.Sprintf("projects/example-project/alertPolicies/%d", 900+len(m.policies))
				stored := dropZero(request).(map[string]any)
				if m.alterFilter && len(m.policies) == 3 {
					condition := stored["conditions"].([]any)[0].(map[string]any)
					for _, key := range []string{"conditionThreshold", "conditionAbsent"} {
						if c, ok := condition[key].(map[string]any); ok {
							c["filter"] = "metric.type=\"other\""
						}
					}
				}
				m.policies = append(m.policies, stored)
				return json.Marshal(dropZero(request))
			}
			return json.Marshal(request)
		},
	}
}

func monitoringStageConfiguration(t *testing.T) (config.ProvisioningConfiguration, []string) {
	t.Helper()
	r, _ := escrowMetadataFixture(t)
	emails, err := monitoringEmails(r.Configuration.Manifest().JSON())
	if err != nil {
		t.Fatal(err)
	}
	return r.Configuration, emails
}

func (m *monitoringProvider) count(prefix string) int {
	n := 0
	for _, insert := range m.inserts {
		if strings.HasPrefix(insert, prefix) {
			n++
		}
	}
	return n
}

func TestMonitoringInstallCreatesGaugesAwaitsHeartbeatThenPolicies(t *testing.T) {
	c, emails := monitoringStageConfiguration(t)
	m := newMonitoringProvider()
	m.heartbeatAt = m.now.Add(3 * time.Minute)
	got, err := installMonitoringPolicies(context.Background(), m.ops(), c, "123456789012", "987654321012345678")
	if err != nil {
		t.Fatal(err)
	}
	if m.count("metric-descriptor:") != len(hostoperation.MetricDescriptors()) || m.count("alert-channel:") != len(emails) || m.count("alert-policy:") != 15 || len(got.Policies) != 15 {
		t.Fatal("incomplete installation", m.inserts)
	}
	firstChannel := len(hostoperation.MetricDescriptors())
	if !strings.HasPrefix(m.inserts[firstChannel], "alert-channel:") {
		t.Fatal("channels or policies created before every gauge and the heartbeat were observed")
	}
	if got.Schema != "DeploymentMonitoringV1" || len(got.CreatedEmail) != len(emails) || len(got.ProtectionGaps) != 1 || !strings.Contains(got.ProtectionGaps[0], "mobile") || got.PoliciesSHA256 == "" {
		t.Fatal("result does not record channels and the mobile gap", got)
	}
	// backup_failed has a zero threshold, which the provider omits; the
	// readback must still have matched it.
	omitted := 0
	for _, p := range m.policies {
		condition := p["conditions"].([]any)[0].(map[string]any)
		if threshold, ok := condition["conditionThreshold"].(map[string]any); ok && threshold["thresholdValue"] == nil {
			omitted++
		}
	}
	if omitted == 0 {
		t.Fatal("fixture does not exercise omitted zero thresholds")
	}
}

func TestMonitoringInstallReusesExactExistingGaugesAndChannels(t *testing.T) {
	c, emails := monitoringStageConfiguration(t)
	m := newMonitoringProvider()
	for _, d := range hostoperation.MetricDescriptors() {
		m.descriptors[d.Type] = metricDescriptorProjectionOf(d)
	}
	for i, email := range emails {
		m.channels = append(m.channels, monitoringChannel{name: fmt.Sprintf("projects/123456789012/notificationChannels/%d", 10+i), kind: "email", email: email, enabled: true, enabledKnown: true})
	}
	m.heartbeatAt = m.now
	got, err := installMonitoringPolicies(context.Background(), m.ops(), c, "123456789012", "987654321012345678")
	if err != nil {
		t.Fatal(err)
	}
	if m.count("metric-descriptor:") != 0 || m.count("alert-channel:") != 0 || len(got.CreatedEmail) != 0 || len(got.Channels) != len(emails) {
		t.Fatal("existing gauges or channels recreated", m.inserts)
	}
}

func TestMonitoringInstallRefusesWithoutRetry(t *testing.T) {
	c, emails := monitoringStageConfiguration(t)
	cases := map[string]struct {
		setup      func(*monitoringProvider)
		maxInserts int
		policies   int
	}{
		"different existing gauge": {func(m *monitoringProvider) {
			d := hostoperation.MetricDescriptors()[0]
			m.descriptors[d.Type] = metricDescriptorProjection{Type: d.Type, MetricKind: "CUMULATIVE", ValueType: "DOUBLE", Labels: []metricLabel{{"check", "STRING"}}}
		}, 0, 0},
		"no heartbeat":     {func(m *monitoringProvider) {}, len(hostoperation.MetricDescriptors()), 0},
		"future heartbeat": {func(m *monitoringProvider) { m.heartbeatAt = m.now.Add(time.Hour) }, len(hostoperation.MetricDescriptors()), 0},
		"ambiguous channel": {func(m *monitoringProvider) {
			m.heartbeatAt = m.now
			for i := 0; i < 2; i++ {
				m.channels = append(m.channels, monitoringChannel{name: fmt.Sprintf("projects/example-project/notificationChannels/%d", i+1), kind: "email", email: emails[0], enabled: true, enabledKnown: true})
			}
		}, len(hostoperation.MetricDescriptors()), 0},
		"existing managed policy": {func(m *monitoringProvider) {
			m.heartbeatAt = m.now
			m.policies = append(m.policies, map[string]any{"name": "projects/example-project/alertPolicies/1", "userLabels": map[string]any{"managed_by": "ctrldb", "environment": "staging"}})
		}, len(hostoperation.MetricDescriptors()) + len(emails), 1},
		"uncertain policy create": {func(m *monitoringProvider) { m.heartbeatAt = m.now; m.fail = "policy-pbm_agent" }, -1, -1},
		"altered readback":        {func(m *monitoringProvider) { m.heartbeatAt = m.now; m.alterFilter = true }, -1, 15},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			m := newMonitoringProvider()
			tc.setup(m)
			if _, err := installMonitoringPolicies(context.Background(), m.ops(), c, "123456789012", "987654321012345678"); err == nil {
				t.Fatal("unsafe installation accepted")
			}
			if tc.maxInserts >= 0 && len(m.inserts) > tc.maxInserts {
				t.Fatal("mutated past the refusal", m.inserts)
			}
			if tc.policies >= 0 && len(m.policies) != tc.policies {
				t.Fatal("unexpected policies", len(m.policies))
			}
			if name == "uncertain policy create" && !strings.HasSuffix(m.inserts[len(m.inserts)-1], "policy-pbm_agent") {
				t.Fatal("continued after an uncertain create", m.inserts)
			}
		})
	}
}

func TestMonitoringInsertTargetsAreClosed(t *testing.T) {
	d := hostoperation.MetricDescriptors()[0]
	base := sdkMonitoringInsertTarget{Account: "operator@example.invalid", Project: "example-project", Kind: "metric-descriptor", RequestID: "11111111-2222-4333-8444-555555555555", Body: metricDescriptorBody(d)}
	if !base.valid() {
		t.Fatal("reviewed descriptor rejected")
	}
	edited := base
	edited.Body = []byte(strings.Replace(string(base.Body), `"GAUGE"`, `"CUMULATIVE"`, 1))
	foreign := base
	foreign.Body = []byte(strings.Replace(string(base.Body), "ctrldb/", "other/", 1))
	policy := base
	policy.Kind, policy.Body = "alert-policy", []byte(`{"userLabels":{"managed_by":"ctrldb","environment":"staging","service":"mongodb","check":"vm_heartbeat"}}`)
	unmanaged := policy
	unmanaged.Body = []byte(`{"userLabels":{"environment":"staging","service":"mongodb","check":"vm_heartbeat"}}`)
	channel := base
	channel.Kind, channel.Body = "alert-channel", []byte(`{"type":"email","labels":{"email_address":"ops@example.invalid"},"userLabels":{"managed_by":"ctrldb","environment":"staging"}}`)
	sms := channel
	sms.Body = []byte(`{"type":"sms","labels":{"number":"+15555550100"},"userLabels":{"managed_by":"ctrldb","environment":"staging"}}`)
	deletion := policy
	deletion.Kind = "alert-policy-delete"
	if !policy.valid() || !channel.valid() {
		t.Fatal("reviewed mutation rejected")
	}
	for name, target := range map[string]sdkMonitoringInsertTarget{"edited descriptor": edited, "foreign descriptor": foreign, "unmanaged policy": unmanaged, "sms channel": sms, "delete": deletion} {
		if target.valid() {
			t.Fatal("unreviewed mutation accepted", name)
		}
	}
}

func TestJSONContainsToleratesOnlyProviderAdditionsAndOmittedZeros(t *testing.T) {
	decode := func(s string) any {
		var v any
		if json.Unmarshal([]byte(s), &v) != nil {
			t.Fatal("fixture")
		}
		return v
	}
	want := decode(`{"a":1,"zero":0,"off":false,"list":[{"k":"v"}],"s":"x"}`)
	if !jsonContains(want, decode(`{"a":1,"list":[{"k":"v","extra":2}],"s":"x","name":"n"}`)) {
		t.Fatal("provider additions or omitted zeros rejected")
	}
	for _, got := range []string{`{"a":2,"list":[{"k":"v"}],"s":"x"}`, `{"a":1,"list":[{"k":"v"},{"k":"w"}],"s":"x"}`, `{"a":1,"list":[{"k":"v"}]}`, `{"a":"1","list":[{"k":"v"}],"s":"x"}`, `{"a":1,"zero":3,"list":[{"k":"v"}],"s":"x"}`} {
		if jsonContains(want, decode(got)) {
			t.Fatal("changed provider value accepted", got)
		}
	}
}

func TestMonitoringPublishedParserIsBoundToVM(t *testing.T) {
	target := monitoringPublishedTarget{Account: "operator@example.invalid", Project: "example-project", ProjectNumber: "123456789012", VM: "example-vm:987654321012345678"}
	wire := func(edit func(map[string]any)) []byte {
		w := map[string]any{"schema": "MonitoringPublishedV1", "account": target.Account, "project": target.Project, "projectNumber": target.ProjectNumber, "vm": target.VM,
			"descriptors": []any{map[string]any{"type": hostoperation.MetricPrefix + "heartbeat", "metricKind": "GAUGE", "valueType": "DOUBLE", "labels": []any{map[string]any{"key": "vm", "valueType": "STRING"}}}},
			"heartbeat":   "2026-10-06T21:05:00Z"}
		edit(w)
		raw, _ := json.Marshal(w)
		return raw
	}
	got, err := parseMonitoringPublished(wire(func(map[string]any) {}), target)
	if err != nil || got.heartbeat.IsZero() || !got.descriptors[hostoperation.MetricPrefix+"heartbeat"].equal(metricDescriptorProjectionOf(hostoperation.MetricDescriptor{Type: hostoperation.MetricPrefix + "heartbeat", Labels: []string{"vm"}})) {
		t.Fatal("valid publication rejected", err)
	}
	for name, edit := range map[string]func(map[string]any){
		"other vm": func(w map[string]any) { w["vm"] = "example-vm:987654321012345679" },
		"foreign metric": func(w map[string]any) {
			w["descriptors"].([]any)[0].(map[string]any)["type"] = "custom.googleapis.com/other/x"
		},
		"bad heartbeat": func(w map[string]any) { w["heartbeat"] = "yesterday" },
		"schema":        func(w map[string]any) { w["schema"] = "MonitoringPublishedV2" },
		"duplicate gauge": func(w map[string]any) {
			w["descriptors"] = append(w["descriptors"].([]any), w["descriptors"].([]any)[0])
		},
	} {
		if _, err := parseMonitoringPublished(wire(edit), target); err == nil {
			t.Fatal("unsafe publication accepted", name)
		}
	}
}

func TestMonitoringStageRequiresActivatedProvider(t *testing.T) {
	for name, r := range map[string]*approvedDeploymentPrerequisites{
		"nil":         nil,
		"no provider": {},
		"enrolled":    {provider: &approvedPrivateNetwork{phase: "host-enrolled"}},
		"poisoned":    {provider: &approvedPrivateNetwork{phase: "host-activated", failed: true}},
		"repeated":    {provider: &approvedPrivateNetwork{phase: "host-activated", monitoringStarted: true}},
		"installed":   {provider: &approvedPrivateNetwork{phase: "monitoring-installed"}},
	} {
		if _, err := r.installMonitoring(context.Background()); err == nil {
			t.Fatal("monitoring admitted", name)
		}
	}
}
