// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func backupTransferFixture(t *testing.T) BackupConfigurationRequest {
	t.Helper()
	home, hb, _ := backupBucketFixture(t, BackupHome)
	dr, db, _ := backupBucketFixture(t, BackupDR)
	dr.PolicyID = "ctrldb-example-dr"
	dr.Writer.UniqueID = "223456789012345678901"
	return BackupConfigurationRequest{Home: home, DR: dr, HomeBucket: hb, DRBucket: db, HomePolicyUID: "home-uid", DRPolicyUID: "dr-uid"}
}

func TestBackupTransferRenderPreservesSourceAndDelegatesIdentity(t *testing.T) {
	r := backupTransferFixture(t)
	p, err := RenderBackupTransfer(r, "ctrldb-example-transfer")
	if err != nil {
		t.Fatal(err)
	}
	var job backupTransferBody
	if json.Unmarshal(p.JobJSON(), &job) != nil {
		t.Fatal("invalid job")
	}
	if job.ServiceAccount != r.DR.Writer.UniqueID || job.Status != "DISABLED" || job.Project != r.Home.Configuration.Project() {
		t.Fatal("wrong identity or initial state")
	}
	if job.Spec.Source.Bucket != r.HomeBucket.Identity.Name || job.Spec.Sink.Bucket != r.DRBucket.Identity.Name || job.Spec.Source.Path != "staging/" || job.Spec.Sink.Path != "staging/" {
		t.Fatal("copy scope changed")
	}
	if job.Spec.Options.DeleteSource || !job.Spec.Options.DeleteSinkOnly || job.Spec.Options.Overwrite != "DIFFERENT" {
		t.Fatal("unsafe copy semantics")
	}
	var schedule struct {
		Schedule, TimeZone, Name string
		HTTPTarget               struct {
			URI, HTTPMethod, Body string
			OAuthToken            struct{ ServiceAccountEmail, Scope string }
		}
	}
	if json.Unmarshal(p.SchedulerJSON(), &schedule) != nil {
		t.Fatal("invalid scheduler")
	}
	if schedule.Schedule != "*/15 * * * *" || schedule.TimeZone != "utc" || schedule.HTTPTarget.OAuthToken.ServiceAccountEmail != r.DR.Writer.Email || schedule.HTTPTarget.HTTPMethod != "POST" || schedule.HTTPTarget.URI != "https://storagetransfer.googleapis.com/v1/transferJobs/ctrldb-example-transfer:run" {
		t.Fatal("wrong invocation")
	}
	raw, err := base64.StdEncoding.DecodeString(schedule.HTTPTarget.Body)
	if err != nil || string(raw) != `{"projectId":"example-project"}` {
		t.Fatal("wrong run project")
	}
	var fields map[string]any
	if json.Unmarshal(p.JobJSON(), &fields) != nil {
		t.Fatal("invalid job")
	}
	for _, key := range []string{"schedule", "replicationSpec", "eventStream"} {
		if _, ok := fields[key]; ok {
			t.Fatal("unintended automatic transfer", key)
		}
	}
	again, err := RenderBackupTransfer(r, "ctrldb-example-transfer")
	if err != nil || again.BindingSHA256() != p.BindingSHA256() || !bytes.Equal(again.JobJSON(), p.JobJSON()) || !bytes.Equal(again.SchedulerJSON(), p.SchedulerJSON()) {
		t.Fatal("unstable rendering")
	}
	jobCopy, scheduleCopy := p.JobJSON(), p.SchedulerJSON()
	jobCopy[0] = 33
	scheduleCopy[0] = 33
	if bytes.Equal(jobCopy, p.JobJSON()) || bytes.Equal(scheduleCopy, p.SchedulerJSON()) {
		t.Fatal("mutable plan")
	}
	r.DR.Writer.UniqueID = "323456789012345678901"
	changed, err := RenderBackupTransfer(r, "ctrldb-example-transfer")
	if err != nil || changed.BindingSHA256() == p.BindingSHA256() {
		t.Fatal("replacement identity retained binding")
	}
}

func TestBackupTransferRejectsUnsafeScope(t *testing.T) {
	for _, name := range []string{"", "ctrldb-", "ctrldb-invalid-", "ctrldb-../other", "transferJobs/ctrldb-example", "ctrldb-" + strings.Repeat("a", 81)} {
		got, err := RenderBackupTransfer(backupTransferFixture(t), name)
		if err == nil || len(got.JobJSON()) != 0 || len(got.SchedulerJSON()) != 0 || got.BindingSHA256() != "" {
			t.Fatal("invalid name accepted", name)
		}
	}
	for _, prefix := range []string{"a/../b", "a//b", "a/./b", "a/"} {
		r := backupTransferFixture(t)
		c := backupDenyManifest(t, r.Home.Configuration, func(p map[string]any) { p["prefix"] = prefix })
		r.Home.Configuration, r.DR.Configuration = c, c
		got, err := RenderBackupTransfer(r, "ctrldb-example")
		if err == nil || len(got.JobJSON()) != 0 {
			t.Fatal("ambiguous prefix accepted", prefix)
		}
	}
	r := backupTransferFixture(t)
	r.DR.Writer.UniqueID = r.Home.Writer.UniqueID
	if _, err := RenderBackupTransfer(r, "ctrldb-example"); err == nil {
		t.Fatal("aliased writer accepted")
	}
}

func TestBackupTransferCronRejectsInexactCadence(t *testing.T) {
	for value, want := range map[string]string{"1m": "*/1 * * * *", "15m": "*/15 * * * *", "30m": "*/30 * * * *", "1h": "0 */1 * * *", "6h": "0 */6 * * *", "24h": "0 0 * * *"} {
		got, err := backupTransferCron(value)
		if err != nil || got != want {
			t.Fatal(value, got, err)
		}
	}
	for _, value := range []string{"", "0m", "-1m", "30s", "90s", "17m", "90m", "5h", "25h", "@hourly"} {
		if got, err := backupTransferCron(value); err == nil || got != "" {
			t.Fatal("inexact cadence accepted", value)
		}
	}
}

func TestBackupTransferRunnerRoleIsExplicitlyProjectWideAndRunOnly(t *testing.T) {
	p, err := RenderBackupTransfer(backupTransferFixture(t), "ctrldb-example")
	if err != nil {
		t.Fatal(err)
	}
	var role struct {
		Title, Description, Stage string
		IncludedPermissions       []string
	}
	if json.Unmarshal(p.RunRoleJSON(), &role) != nil {
		t.Fatal("invalid role")
	}
	if role.Stage != "GA" || role.Title == "" || !strings.Contains(role.Description, "throughout the project") || len(role.IncludedPermissions) != 1 || role.IncludedPermissions[0] != "storagetransfer.jobs.run" {
		t.Fatal("role expanded or scope concealed")
	}
	original := p.RunRoleJSON()
	copy := p.RunRoleJSON()
	copy[0] = 33
	if bytes.Equal(copy, p.RunRoleJSON()) || !bytes.Equal(original, p.RunRoleJSON()) {
		t.Fatal("mutable role")
	}
	again, err := RenderBackupTransfer(backupTransferFixture(t), "ctrldb-example")
	if err != nil || !bytes.Equal(again.RunRoleJSON(), p.RunRoleJSON()) || again.BindingSHA256() != p.BindingSHA256() {
		t.Fatal("unstable role binding")
	}
	if len((BackupTransferPlan{}).RunRoleJSON()) != 0 {
		t.Fatal("zero plan contains permissions")
	}
}
