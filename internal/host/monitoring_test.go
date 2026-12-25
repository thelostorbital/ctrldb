// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package host

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/config"
)

func monitoringFixture(t *testing.T) (map[string]any, MonitoringTarget, MonitoringChannels) {
	t.Helper()
	m := stackManifest(t)
	m["spec"].(map[string]any)["monitoring"].(map[string]any)["criticalOverride"] = []any{"backup_stale"}
	return m, MonitoringTarget{"123456789012", "987654321012345678"}, MonitoringChannels{
		Email:  map[string]string{"alerts@example.com": "projects/example-project/notificationChannels/101"},
		Mobile: "projects/123456789012/notificationChannels/102",
	}
}

func TestMonitoringPoliciesBindOriginalInstanceAndCriticalRouting(t *testing.T) {
	m, target, channels := monitoringFixture(t)
	c := stackConfiguration(t, m)
	got, err := RenderProvisionedMonitoring(c, target, channels)
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		ManifestSHA256 string
		Policies       []monitoringPolicy
	}
	if json.Unmarshal(got.JSON(), &wire) != nil || wire.ManifestSHA256 != c.Revision() || len(wire.Policies) != 15 {
		t.Fatal("incomplete reviewed policy set")
	}
	critical := map[string]bool{"vm_heartbeat": true, "mongodb_primary": true, "pbm_agent": true, "pitr_stopped": true, "backup_failed": true, "tls_expiring_14": true, "backup_stale": true}
	seen := map[string]bool{}
	for _, p := range wire.Policies {
		if seen[p.Check] {
			t.Fatal("duplicate policy")
		}
		seen[p.Check] = true
		var body struct {
			Name                 string
			Enabled              bool
			Combiner             string
			NotificationChannels []string
			UserLabels           map[string]string
			Conditions           []struct {
				ConditionThreshold map[string]any
				ConditionAbsent    map[string]any
			}
			AlertStrategy struct {
				AutoClose           string
				NotificationPrompts []string
			}
		}
		if json.Unmarshal(p.Body, &body) != nil {
			t.Fatal("invalid policy")
		}
		if body.Name != "" || !body.Enabled || body.Combiner != "OR" || len(body.Conditions) != 1 || body.UserLabels["check"] != p.Check {
			t.Fatal("unsafe policy body")
		}
		wantChannels := 1
		if critical[p.Check] {
			wantChannels = 2
		}
		if p.Critical != critical[p.Check] || len(body.NotificationChannels) != wantChannels || !strings.Contains(string(p.Body), channels.Email["alerts@example.com"]) {
			t.Fatalf("wrong routing for %s", p.Check)
		}
		if strings.Contains(string(p.Body), channels.Mobile) != critical[p.Check] {
			t.Fatal("critical mobile routing lost")
		}
		cond := body.Conditions[0].ConditionThreshold
		if p.Check == "vm_heartbeat" {
			cond = body.Conditions[0].ConditionAbsent
		}
		filter, ok := cond["filter"].(string)
		if !ok || !strings.Contains(filter, `resource.labels.project_id="example-project"`) {
			t.Fatal("project filter missing")
		}
		if p.Check == "vm_heartbeat" {
			if !strings.Contains(filter, `resource.type="global"`) || !strings.Contains(filter, c.Instance()+":"+target.InstanceID) {
				t.Fatal("heartbeat can collide with replacement")
			}
		} else if !strings.Contains(filter, `resource.labels.instance_id="`+target.InstanceID+`"`) || !strings.Contains(filter, `resource.labels.zone="`+c.Zone()+`"`) {
			t.Fatal("policy not pinned to original VM")
		}
		if p.Check == "filesystem_full" && (!strings.Contains(filter, `metric.type="custom.googleapis.com/ctrldb/filesystem_used_percent"`) || !strings.Contains(filter, `full_match("(root|data)")`)) {
			t.Fatal("filesystem filter not bound to the host-published root and data mounts")
		}
		if p.Check == "memory_pressure" && !strings.Contains(filter, `metric.type="custom.googleapis.com/ctrldb/memory_used_percent"`) {
			t.Fatal("memory policy reads an uninstalled agent metric")
		}
		if strings.Contains(filter, "agent.googleapis.com") {
			t.Fatal("policy depends on an uninstalled vendor agent")
		}
		// Absence checks are limited to one day; the 30-hour deadline is a
		// threshold on the host-published age since the last backup run.
		if p.Check == "backup_missed" && (cond["thresholdValue"] != float64(108000) || !strings.Contains(filter, `metric.labels.check="backup_run"`)) {
			t.Fatal("missed-backup interval changed")
		}
		if p.Check == "backup_failed" && cond["duration"] != "0s" {
			t.Fatal("backup failure detection delayed")
		}
		closeAfter := "1800s"
		if strings.HasPrefix(p.Check, "tls_expiring_") {
			closeAfter = "604800s"
		}
		if body.AlertStrategy.AutoClose != closeAfter || strings.Join(body.AlertStrategy.NotificationPrompts, ",") != "OPENED,CLOSED" {
			t.Fatal("incident lifecycle changed")
		}
	}
	for check := range critical {
		if !seen[check] {
			t.Fatal("missing critical policy")
		}
	}
	sum := sha256.Sum256(got.JSON())
	if got.SHA256() != hex.EncodeToString(sum[:]) {
		t.Fatal("incorrect review digest")
	}
	original := got.JSON()
	detached := got.JSON()
	detached[0] = '!'
	again, err := RenderProvisionedMonitoring(c, target, channels)
	if err != nil || !bytes.Equal(original, again.JSON()) || !bytes.Equal(original, got.JSON()) {
		t.Fatal("noncanonical or mutable render")
	}
	target.InstanceID = "987654321012345679"
	changed, err := RenderProvisionedMonitoring(c, target, channels)
	if err != nil || changed.SHA256() == got.SHA256() {
		t.Fatal("replacement VM retained old review")
	}
}

func TestMonitoringRefusesAmbiguousTargetsAndChannelMappings(t *testing.T) {
	for _, fault := range []string{"empty config", "instance name", "overflow", "project", "foreign mobile", "foreign email", "missing email", "extra email", "same channel", "aliased channel", "disabled"} {
		t.Run(fault, func(t *testing.T) {
			m, target, channels := monitoringFixture(t)
			switch fault {
			case "instance name":
				target.InstanceID = "example-vm"
			case "overflow":
				target.InstanceID = "99999999999999999999"
			case "project":
				target.ProjectNumber = "not-numeric"
			case "foreign mobile":
				channels.Mobile = "projects/other-project/notificationChannels/102"
			case "foreign email":
				channels.Email["alerts@example.com"] = "projects/other-project/notificationChannels/101"
			case "missing email":
				delete(channels.Email, "alerts@example.com")
			case "extra email":
				channels.Email["other@example.invalid"] = "projects/example-project/notificationChannels/103"
			case "same channel":
				channels.Email["alerts@example.com"] = channels.Mobile
			case "aliased channel":
				channels.Email["alerts@example.com"] = "projects/example-project/notificationChannels/102"
			case "disabled":
				m["spec"].(map[string]any)["automations"].(map[string]any)["AUTO-04"].(map[string]any)["mode"] = "off"
			}
			c := stackConfiguration(t, m)
			if fault == "empty config" {
				c = config.ProvisioningConfiguration{}
			}
			got, err := RenderProvisionedMonitoring(c, target, channels)
			if err == nil || len(got.JSON()) != 0 || got.SHA256() != "" {
				t.Fatal("unsafe desired policy accepted")
			}
		})
	}
}

func TestMonitoringChannelLimitIncludesRequiredMobile(t *testing.T) {
	for _, count := range []int{15, 16} {
		t.Run(strconv.Itoa(count), func(t *testing.T) {
			m, target, channels := monitoringFixture(t)
			emails := make([]any, 0, count)
			channels.Email = map[string]string{}
			for i := 0; i < count; i++ {
				email := "operator" + strconv.Itoa(i) + "@example.invalid"
				emails = append(emails, email)
				channels.Email[email] = "projects/example-project/notificationChannels/" + strconv.Itoa(200+i)
			}
			m["spec"].(map[string]any)["monitoring"].(map[string]any)["channels"].(map[string]any)["email"] = emails
			got, err := RenderProvisionedMonitoring(stackConfiguration(t, m), target, channels)
			if count == 16 {
				if err == nil || len(got.JSON()) != 0 {
					t.Fatal("policy exceeds provider channel limit")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var wire struct{ Policies []monitoringPolicy }
			if json.Unmarshal(got.JSON(), &wire) != nil {
				t.Fatal("invalid render")
			}
			for _, p := range wire.Policies {
				var body struct{ NotificationChannels []string }
				if json.Unmarshal(p.Body, &body) != nil {
					t.Fatal("invalid policy")
				}
				want := 15
				if p.Critical {
					want = 16
				}
				if len(body.NotificationChannels) != want {
					t.Fatal("channel truncated to fit provider limit")
				}
			}
		})
	}
}

// Disposable acceptance environments install the same reviewed policies, scoped
// to their own environment label, so apply can complete and teardown removes them.
func TestMonitoringRendersDisposableEnvironment(t *testing.T) {
	m, target, channels := monitoringFixture(t)
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.ReplaceAll(raw, []byte("ctrldb-"), []byte("ctrldb-test-"))
	if json.Unmarshal(raw, &m) != nil {
		t.Fatal("fixture")
	}
	metadata := m["metadata"].(map[string]any)
	metadata["name"], metadata["class"] = "test-staging", "disposable"
	got, err := RenderProvisionedMonitoring(stackConfiguration(t, m), target, channels)
	if err != nil {
		t.Fatal("disposable environment refused", err)
	}
	var review struct {
		Policies []struct {
			Check string
			Body  struct {
				DisplayName string            `json:"displayName"`
				UserLabels  map[string]string `json:"userLabels"`
			}
		}
	}
	if json.Unmarshal(got.JSON(), &review) != nil || len(review.Policies) != len(phaseOneAlerts()) {
		t.Fatal("disposable policy set incomplete")
	}
	for _, p := range review.Policies {
		if p.Body.UserLabels["environment"] != "test-staging" || p.Body.UserLabels["managed_by"] != "ctrldb" || !strings.HasPrefix(p.Body.DisplayName, "MongoDB test-staging ") {
			t.Fatal("disposable policy not scoped to its environment", p.Check, p.Body)
		}
	}
}

// Without the Cloud Mobile app channel, critical alerts still reach email and
// the rendered review records the gap instead of silently dropping routing.
func TestMonitoringWithoutMobileRoutesCriticalToEmailAndRecordsGap(t *testing.T) {
	m, target, channels := monitoringFixture(t)
	channels.Mobile = ""
	got, err := RenderProvisionedMonitoring(stackConfiguration(t, m), target, channels)
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		ProtectionGaps []string
		Policies       []monitoringPolicy
	}
	if json.Unmarshal(got.JSON(), &wire) != nil || len(wire.ProtectionGaps) != 1 || !strings.Contains(wire.ProtectionGaps[0], "mobile") || len(wire.Policies) != 15 {
		t.Fatal("missing mobile gap not recorded", wire.ProtectionGaps)
	}
	for _, p := range wire.Policies {
		var body struct{ NotificationChannels []string }
		if json.Unmarshal(p.Body, &body) != nil || len(body.NotificationChannels) != 1 || body.NotificationChannels[0] != channels.Email["alerts@example.com"] {
			t.Fatal("critical policy lost email routing", p.Check)
		}
	}
}

// The manifest schema admits exactly the rendered checks as critical
// overrides, so an unknown name is refused at plan time instead of after the
// VM exists, and every admitted name renders.
func TestCriticalOverrideVocabularyMatchesRenderedChecks(t *testing.T) {
	for _, shape := range phaseOneAlerts() {
		m, target, channels := monitoringFixture(t)
		m["spec"].(map[string]any)["monitoring"].(map[string]any)["criticalOverride"] = []any{shape.slug}
		if _, err := RenderProvisionedMonitoring(stackConfiguration(t, m), target, channels); err != nil {
			t.Fatal("admitted override does not render", shape.slug)
		}
	}
	m, _, _ := monitoringFixture(t)
	m["spec"].(map[string]any)["monitoring"].(map[string]any)["criticalOverride"] = []any{"mongodb_down"}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	document, err := config.DecodeManifest(raw)
	if err == nil {
		_, err = config.ProvisioningConfigurationFromManifest(document)
	}
	if err == nil {
		t.Fatal("unknown critical override accepted by the manifest")
	}
}
