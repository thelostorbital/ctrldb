// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

func TestHeartbeatCheckIsPendingOnlyWhileTheDeploymentIsNew(t *testing.T) {
	now := time.Date(2026, 10, 13, 12, 0, 0, 0, time.UTC)
	cases := map[string]struct {
		last, completed time.Time
		state           string
	}{
		"recent":              {now.Add(-4 * time.Minute), now.Add(-time.Hour), "verified"},
		"new, none yet":       {time.Time{}, now.Add(-5 * time.Minute), "pending"},
		"old, none":           {time.Time{}, now.Add(-time.Hour), "failed"},
		"stale":               {now.Add(-monitoringHeartbeatFresh - time.Second), now.Add(-time.Hour), "failed"},
		"new, stale earlier":  {now.Add(-monitoringHeartbeatFresh - time.Minute), now.Add(-time.Minute), "pending"},
		"from the future":     {now.Add(2 * time.Minute), now.Add(-time.Hour), "failed"},
		"slight clock offset": {now.Add(30 * time.Second), now.Add(-time.Hour), "verified"},
	}
	for name, tc := range cases {
		if got := heartbeatCheck(tc.last, tc.completed, now); got.State != tc.state {
			t.Fatal(name, got)
		}
	}
}

func TestAlertPoliciesCheckRequiresExactlyTheInstalledEnabledPolicies(t *testing.T) {
	recorded := []string{"projects/1/alertPolicies/b", "projects/1/alertPolicies/a"}
	policy := func(name string, enabled any) map[string]any {
		p := map[string]any{"name": name}
		if enabled != nil {
			p["enabled"] = enabled
		}
		return p
	}
	cases := map[string]struct {
		listed []map[string]any
		state  string
	}{
		"installed": {[]map[string]any{policy("projects/1/alertPolicies/a", true), policy("projects/1/alertPolicies/b", true)}, "verified"},
		"disabled":  {[]map[string]any{policy("projects/1/alertPolicies/a", true), policy("projects/1/alertPolicies/b", false)}, "failed"},
		"missing":   {[]map[string]any{policy("projects/1/alertPolicies/a", true)}, "failed"},
		"extra":     {[]map[string]any{policy("projects/1/alertPolicies/a", true), policy("projects/1/alertPolicies/b", true), policy("projects/1/alertPolicies/c", true)}, "failed"},
		"replaced":  {[]map[string]any{policy("projects/1/alertPolicies/a", true), policy("projects/1/alertPolicies/z", true)}, "failed"},
	}
	for name, tc := range cases {
		if got := alertPoliciesCheck(recorded, tc.listed); got.State != tc.state {
			t.Fatal(name, got)
		}
	}
	if got := alertPoliciesCheck(nil, nil); got.State != "failed" {
		t.Fatal("no recorded policies verified", got)
	}
}

func TestDeploymentVerificationStates(t *testing.T) {
	ok := VerifyCheck{State: "verified"}
	v := DeploymentVerification{DRCopy: DRCopyCheck{State: "verified"}, Heartbeat: ok, Alerts: ok, Firewalls: ok, BackupTags: ok}
	if !v.Verified() || v.Failed() {
		t.Fatal("all verified")
	}
	for _, drift := range []func(*DeploymentVerification){
		func(v *DeploymentVerification) { v.Firewalls.State = "failed" },
		func(v *DeploymentVerification) { v.BackupTags.State = "failed" },
	} {
		changed := v
		drift(&changed)
		if changed.Verified() || !changed.Failed() {
			t.Fatal("firewall or backup tag drift not failed")
		}
	}
	v.DRCopy.State = "pending"
	if v.Verified() || v.Failed() {
		t.Fatal("pending")
	}
	v.Alerts.State = "failed"
	if !v.Failed() {
		t.Fatal("failed")
	}
}

func TestFirewallCheckRequiresTheCreatedRuleUnchanged(t *testing.T) {
	created := `{"id":"111","name":"ctrldb-app","network":"https://www.googleapis.com/compute/v1/projects/p/global/networks/n","direction":"INGRESS","priority":1000,"disabled":false,"sourceServiceAccounts":["b@p.iam.gserviceaccount.com","a@p.iam.gserviceaccount.com"],"targetServiceAccounts":["host@p.iam.gserviceaccount.com"],"sourceRanges":[],"sourceTags":null,"targetTags":[],"denied":[],"allowed":[{"IPProtocol":"tcp","ports":["27017"]}],"logConfig":{"enable":true}}`
	resource := provision.TeardownResource{Kind: "compute-firewall-application", Name: "ctrldb-app", ID: "111"}
	f := verifyFirewall{resource, []byte(created)}
	// The live rule: same content, other list order, extra provider fields.
	live := `{"kind":"compute#firewall","id":"111","name":"ctrldb-app","creationTimestamp":"2026-12-01T00:00:00.000-08:00","network":"https://www.googleapis.com/compute/v1/projects/p/global/networks/n","direction":"INGRESS","priority":1000,"sourceServiceAccounts":["a@p.iam.gserviceaccount.com","b@p.iam.gserviceaccount.com"],"targetServiceAccounts":["host@p.iam.gserviceaccount.com"],"allowed":[{"IPProtocol":"tcp","ports":["27017"]}],"logConfig":{"enable":true}}`
	cases := map[string]struct {
		observed teardownObservation
		state    string
	}{
		"unchanged":  {teardownObservation{Exists: true, Resource: []byte(live)}, "verified"},
		"missing":    {teardownObservation{}, "failed"},
		"replaced":   {teardownObservation{Exists: true, Resource: []byte(strings.Replace(live, `"id":"111"`, `"id":"222"`, 1))}, "failed"},
		"opened":     {teardownObservation{Exists: true, Resource: []byte(strings.Replace(live, `"direction"`, `"sourceRanges":["0.0.0.0/0"],"direction"`, 1))}, "failed"},
		"other port": {teardownObservation{Exists: true, Resource: []byte(strings.Replace(live, `"27017"`, `"22"`, 1))}, "failed"},
		"disabled":   {teardownObservation{Exists: true, Resource: []byte(strings.Replace(live, `"priority":1000`, `"priority":1000,"disabled":true`, 1))}, "failed"},
		"no logging": {teardownObservation{Exists: true, Resource: []byte(strings.Replace(live, `"enable":true`, `"enable":false`, 1))}, "failed"},
		"new source": {teardownObservation{Exists: true, Resource: []byte(strings.Replace(live, `"a@p.iam`, `"x@p.iam`, 1))}, "failed"},
		"unreadable": {teardownObservation{Exists: true, Resource: []byte(`{"id":"111","name":"ctrldb-app","allowed":"all"}`)}, "failed"},
	}
	for name, tc := range cases {
		if got := firewallCheck(f, tc.observed); got.State != tc.state {
			t.Fatal(name, got)
		}
	}
}

func TestVerifyBindingBucketReadsTheRecordedBindingName(t *testing.T) {
	parent := "//storage.googleapis.com/projects/_/buckets/ctrldb-backup-1"
	b := provision.TeardownResource{Kind: "tag-binding", Name: "tagBindings/" + url.PathEscape(parent) + "/tagValues/123", ID: "tagValues/123"}
	if bucket, ok := verifyBindingBucket(b); !ok || bucket != "ctrldb-backup-1" {
		t.Fatal("recorded binding bucket", bucket, ok)
	}
	for name, binding := range map[string]provision.TeardownResource{
		"other value":  {Name: b.Name, ID: "tagValues/999"},
		"no prefix":    {Name: strings.TrimPrefix(b.Name, "tagBindings/"), ID: b.ID},
		"not a bucket": {Name: "tagBindings/" + url.PathEscape("//compute.googleapis.com/projects/p/zones/z/instances/1") + "/tagValues/123", ID: b.ID},
	} {
		if _, ok := verifyBindingBucket(binding); ok {
			t.Fatal(name)
		}
	}
}
