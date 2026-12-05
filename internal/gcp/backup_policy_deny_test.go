// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
)

func TestBackupPolicyDenyRequiresOriginalConfigurationAndExactDeniedTuple(t *testing.T) {
	client, sdk := testReadClient(t, "valid", 5*time.Second)
	if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 9, 18, 0, 1, 0, 0, time.UTC)
	client.clock = func() time.Time { return now }
	request := backupConfigurationFixture(t, sdk)
	observed, err := client.ObserveBackupConfiguration(context.Background(), "operator@example.invalid", request)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := normalizeBackupConfiguration(observed, now)
	if err != nil {
		t.Fatal(err)
	}
	probes, err := backupAccessProbes("operator@example.invalid", request)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	var objectProbe backupAccessProbe
	for _, probe := range probes {
		proof, err := proveBackupPolicyDeny("operator@example.invalid", probe, request, snapshot, now, now.Add(5*time.Minute))
		if probe.Expectation != backupAccessDenied {
			if err == nil || proof != (backupPolicyBoundDeny{}) {
				t.Fatal("policy denial proved grant or absent grant", probe)
			}
			continue
		}
		if err != nil || !proof.ConditionValue || proof.Source != "original-policy-and-regional-tag-v1" {
			t.Fatal("denial not proved", probe, err)
		}
		count++
		if probe.Probe.StepID == BackupHome && probe.Probe.Permission == "storage.objects.delete" && probe.Probe.Principal == "operator@example.invalid" {
			objectProbe = probe
		}
	}
	if count != 38 {
		t.Fatal("denial coverage", count)
	}
	type input struct {
		account    string
		probe      backupAccessProbe
		request    BackupConfigurationRequest
		snapshot   backupConfigurationSnapshot
		now, until time.Time
	}
	cases := map[string]func(*input){
		"wrong account":              func(x *input) { x.account = "foreign@example.invalid" },
		"unlisted principal":         func(x *input) { x.probe.Probe.Principal = "foreign@example.invalid" },
		"writer exception":           func(x *input) { x.probe.Probe.Principal = x.request.Home.Writer.Email },
		"grant expectation":          func(x *input) { x.probe.Expectation = backupAccessGranted },
		"unlisted permission":        func(x *input) { x.probe.Probe.Permission = "storage.objects.get" },
		"foreign object":             func(x *input) { x.probe.Probe.ResourceName += "-foreign" },
		"foreign resource":           func(x *input) { x.probe.Probe.FullResourceName += "-foreign" },
		"wrong class":                func(x *input) { x.probe.Probe.StepID = BackupDR },
		"manifest":                   func(x *input) { x.snapshot.ManifestSHA256 = "" },
		"bucket replacement":         func(x *input) { x.snapshot.Home.Bucket.Original.Generation++ },
		"policy replacement":         func(x *input) { x.snapshot.Home.Deny.UID = "replacement-policy" },
		"foreign policy":             func(x *input) { x.snapshot.Home.Deny.Name += "-foreign" },
		"changed rules":              func(x *input) { x.snapshot.Home.Deny.PolicySHA256 = backupHash([]byte("changed rules")) },
		"changed binding":            func(x *input) { x.snapshot.Home.Deny.BindingSHA256 = backupHash([]byte("changed binding")) },
		"missing etag":               func(x *input) { x.snapshot.Home.Deny.Etag = "" },
		"future update":              func(x *input) { x.snapshot.Home.Deny.UpdatedAt = x.now.Add(time.Second) },
		"missing creation":           func(x *input) { x.snapshot.Home.Deny.CreatedAt = time.Time{} },
		"different observation time": func(x *input) { x.snapshot.Home.Deny.ObservedAt = x.now.Add(time.Second) },
		"missing observation time":   func(x *input) { x.snapshot.Home.Bucket.ObservedAt = time.Time{} },
		"future observation":         func(x *input) { x.now = x.now.Add(-time.Second) },
		"expired":                    func(x *input) { x.now = x.until },
		"extended lifetime":          func(x *input) { x.until = x.until.Add(time.Second) },
		"foreign tag key":            func(x *input) { x.snapshot.Home.Deny.Tags.KeyID = x.request.DR.TagValueID },
		"wrong class tag":            func(x *input) { x.snapshot.Home.Deny.Tags.ValueID = x.request.DR.TagValueID },
		"foreign tag parent":         func(x *input) { x.snapshot.Home.Deny.Tags.Parent += "-foreign" },
		"foreign region":             func(x *input) { x.snapshot.Home.Deny.Tags.Location = "foreign-region" },
		"foreign binding":            func(x *input) { x.snapshot.Home.Deny.Tags.BindingName += "-foreign" },
		"missing tag hash":           func(x *input) { x.snapshot.Home.Deny.Tags.SHA256 = "" },
		"missing key etag":           func(x *input) { x.snapshot.Home.Deny.Tags.KeyEtag = "" },
		"missing value etag":         func(x *input) { x.snapshot.Home.Deny.Tags.ValueEtag = "" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			x := input{"operator@example.invalid", objectProbe, request, snapshot, now, now.Add(observation.MaxEvidenceLifetime)}
			mutate(&x)
			proof, err := proveBackupPolicyDeny(x.account, x.probe, x.request, x.snapshot, x.now, x.until)
			if err == nil || proof != (backupPolicyBoundDeny{}) {
				t.Fatal("invalid evidence produced denial proof")
			}
		})
	}
}
