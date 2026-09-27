// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// Read-only acceptance of a separately recorded original insertion. The file
// is private operator evidence, never imported as production creation custody.
// Historical parsing does not renew the expired creation verification window.
func TestLiveSDKControlBucketReadback(t *testing.T) {
	path := os.Getenv("CTRLDB_LIVE_CONTROL_CREATION")
	if path == "" {
		t.Skip("live control bucket readback not requested")
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) > 128<<10 {
		t.Fatal("private original creation evidence unavailable")
	}
	var in struct {
		Account, Project, ProjectNumber string
		Request, Response               json.RawMessage
		DispatchedAt, ReceivedAt        time.Time
	}
	if decodeProviderJSON(raw, &in, false) != nil {
		t.Fatal("invalid private creation evidence")
	}
	var body provisionedControlBucketBody
	if decodeProviderJSON(in.Request, &body, false) != nil {
		t.Fatal("invalid original request")
	}
	canonical, err := json.Marshal(body)
	if err != nil {
		t.Fatal("invalid original request encoding")
	}
	s, err := parseControlBucketSubmission(in.Response, sdkControlBucketInsertTarget{in.Account, in.Project, canonical}, in.ProjectNumber, in.DispatchedAt.UTC(), in.ReceivedAt.UTC())
	if err != nil {
		t.Fatal("original provider insertion response rejected", err)
	}
	executable := os.Getenv("CTRLDB_VERIFY_SDK_PATH")
	home, err := os.UserHomeDir()
	if err != nil || executable == "" {
		t.Fatal("explicit SDK and home required")
	}
	config := os.Getenv("CLOUDSDK_CONFIG")
	if config == "" {
		config = filepath.Join(home, ".config", "gcloud")
	}
	c, err := NewReadClient(ReadClientOptions{GcloudPath: executable, SearchPath: filepath.Dir(executable) + string(os.PathListSeparator) + os.Getenv("PATH"), Home: home, CloudSDKConfig: config, Locale: "C.UTF-8", CommandTimeout: 30 * time.Second, EvidenceTTL: time.Minute, Clock: time.Now})
	if err != nil {
		t.Fatal("SDK reader rejected")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	runtime, err := discoverSDKRuntime(ctx, c.boundary, c.identitySnapshotRequest())
	if err != nil {
		t.Fatal("SDK runtime unavailable")
	}
	profile, request, err := controlBucketSubmissionRequest(s.target)
	if err != nil {
		t.Fatal("original target rejected")
	}
	var guard *deploymentDeletionGuardRequest
	var originalGuard []byte
	if guardPath := os.Getenv("CTRLDB_LIVE_DELETION_GUARD"); guardPath != "" {
		if os.Getenv("CTRLDB_LIVE_CONTROL_LOCK_ENVIRONMENT") == "" {
			t.Fatal("guard verification requires an explicit lock environment")
		}
		guardRaw, err := os.ReadFile(guardPath)
		var request deploymentDeletionGuardRequest
		if err != nil || len(guardRaw) > 128<<10 || decodeProviderJSON(guardRaw, &request, false) != nil || request.Account != in.Account || request.Project != in.Project || request.ProjectNumber != in.ProjectNumber {
			t.Fatal("guard must match the original control project and actor")
		}
		originalGuard, err = parseDeploymentDeletionGuard(request.Original, request, time.Now().UTC())
		if err != nil {
			t.Fatal("original guard rejected")
		}
		guard = &request
	}
	readIdentity := func(expected commandContext) (commandContext, error) {
		if guard == nil {
			current, _, err := c.readSDKIdentity(ctx, runtime, expected)
			return current, err
		}
		current, policy, err := c.readSDKGuardedIdentity(ctx, runtime, expected, *guard)
		if err != nil || !bytes.Equal(policy, originalGuard) {
			return commandContext{}, errBackupDeny
		}
		return current, nil
	}
	common, err := readIdentity(commandContext{account: in.Account, project: in.Project, projectNumber: in.ProjectNumber})
	if err != nil || common.projectNumber != in.ProjectNumber {
		t.Fatal("original project/guard identity unavailable")
	}
	checkBucket := func() {
		metadata, err := c.run(ctx, "LiveOriginalControlBucket", globalArguments(common, "storage", "buckets", "describe", "gs://"+profile.Name, "--raw", "--format="+strings.TrimSuffix(backupBucketProjection, ")")+",labels)"))
		if err != nil {
			t.Fatal("current metadata unavailable")
		}
		digest, err := compareDeploymentControlBucket(metadata, profile, s.original, request, in.ProjectNumber, time.Now().UTC())
		if err != nil || digest != s.settingsSHA256 {
			t.Fatal("current bucket differs from original insertion", err)
		}
	}
	checkBucket()
	if environment := os.Getenv("CTRLDB_LIVE_CONTROL_LOCK_ENVIRONMENT"); environment != "" {
		name, err := control.LockObjectName(environment)
		if err != nil || environment != body.Labels["environment"] {
			t.Fatal("explicit lock environment must match original creation")
		}
		reader := backupAccessReader{client: c, common: common, runtime: runtime, request: c.identitySnapshotRequest()}
		bucket := "projects/_/buckets/" + profile.Name
		var probes []backupAccessProbe
		for _, permission := range []string{"storage.objects.get", "storage.objects.create", "storage.objects.delete"} {
			probe := backupAccessProbe{Probe: IAMProbe{StepID: "deployment-ownership", Principal: in.Account, Permission: permission, FullResourceName: "//storage.googleapis.com/" + bucket, ResourceName: bucket + "/objects/" + name.String(), ResourceType: "storage.googleapis.com/Object", ResourceService: "storage.googleapis.com"}, Expectation: backupAccessGranted}
			probes = append(probes, probe)
		}
		if guard != nil {
			probes = append(probes, deploymentControlDeletionProbes(*guard, s.original)...)
		}
		if _, err := reader.readDecisions(ctx, probes); err != nil {
			t.Fatal("exact lock-object permission matrix not proven", err)
		}
		t.Log("exact lock get/create/overwrite permissions verified; no lock created or acquired")
	}
	checkBucket()
	if guard != nil {
		t.Log("original guard bracket and explicit current-actor project/bucket deletion denial verified; trusted-admin assumption, no mutation authority")
	}
	final, err := readIdentity(common)
	if err != nil || final != common || ctx.Err() != nil {
		t.Fatal("identity drift or expired readback")
	}
	t.Log("original insertion parsed and current SDK metadata matched twice; no mutations or custody authorization")
}
