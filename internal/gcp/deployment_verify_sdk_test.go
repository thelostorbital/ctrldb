// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// verifyFollowUpProvider adds, in front of the completed-apply composite, the
// provider state that appears after apply: the DR job's first run and its
// copied objects, and the host's heartbeat; and it serves apply's firewall
// rules as apply read them back. A drift mode changes one answer. It records
// every request so the test can prove verify wrote nothing.
type verifyFollowUpProvider struct {
	base      http.RoundTripper
	now       func() time.Time
	mu        sync.Mutex
	mode      string
	calls     []string
	firewalls map[string]json.RawMessage // by provider ID
}

const verifyRunName = "transferOperations/transferJobs-ctrldb-verify-1"

func (p *verifyFollowUpProvider) RoundTrip(r *http.Request) (*http.Response, error) {
	p.mu.Lock()
	p.calls = append(p.calls, r.Method+" "+r.URL.Host+r.URL.Path)
	mode := p.mode
	p.mu.Unlock()
	reply := func(status int, body any) (*http.Response, error) {
		if latency := providerLatency(); latency > 0 {
			select {
			case <-r.Context().Done():
				return nil, r.Context().Err()
			case <-time.After(latency):
			}
			liveCountRequest(r)
		}
		response := compositeJSON(status, body)
		response.Request = r
		return response, nil
	}
	now := p.now().UTC()
	started := now.Add(-30 * time.Minute)
	path := r.URL.Path
	switch {
	case r.URL.Host == "compute.googleapis.com" && r.Method == http.MethodGet && strings.Contains(path, "/global/firewalls/"):
		id := path[strings.LastIndex(path, "/")+1:]
		created, ok := p.firewalls[id]
		switch {
		case mode == "firewalls-denied":
			return reply(403, compositeGoogleError(403, "permission denied"))
		case !ok || mode == "firewall-deleted":
			return reply(404, compositeGoogleError(404, "not found"))
		}
		var rule map[string]any
		if json.Unmarshal(created, &rule) != nil {
			return reply(500, compositeGoogleError(500, "firewall"))
		}
		rule["kind"] = "compute#firewall"
		if mode == "firewall-opened" {
			rule["sourceRanges"] = []string{"0.0.0.0/0"}
		}
		return reply(200, rule)
	case strings.HasSuffix(r.URL.Host, "cloudresourcemanager.googleapis.com") && r.Method == http.MethodGet && path == "/v3/tagBindings" && mode == "tag-binding-removed":
		return reply(200, map[string]any{"tagBindings": []any{}})
	case strings.HasSuffix(r.URL.Host, "cloudresourcemanager.googleapis.com") && r.Method == http.MethodGet && path == "/v3/tagBindings" && mode == "tag-bindings-denied":
		return reply(403, compositeGoogleError(403, "permission denied"))
	case r.URL.Host == "storagetransfer.googleapis.com" && r.Method == http.MethodGet && strings.HasPrefix(path, "/v1/transferOperations/"):
		if mode == "dr-run-denied" {
			return reply(403, compositeGoogleError(403, "permission denied"))
		}
		status := "SUCCESS"
		if mode == "dr-run-failed" {
			status = "FAILED"
		}
		var job string
		p.mu.Lock()
		for _, call := range p.calls {
			if rest, ok := strings.CutPrefix(call, "GET storagetransfer.googleapis.com/v1/transferJobs/"); ok {
				job = "transferJobs/" + rest
			}
		}
		p.mu.Unlock()
		return reply(200, map[string]any{"name": strings.TrimPrefix(path, "/v1/"), "done": true, "metadata": map[string]any{"status": status, "transferJobName": job, "startTime": started.Format(time.RFC3339Nano), "counters": map[string]any{}}})
	case r.URL.Host == "storagetransfer.googleapis.com" && r.Method == http.MethodGet && strings.HasPrefix(path, "/v1/transferJobs/"):
		res, err := p.base.RoundTrip(r)
		if err != nil || res.StatusCode != 200 {
			return res, err
		}
		raw, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		var job map[string]any
		if json.Unmarshal(raw, &job) != nil {
			return reply(500, compositeGoogleError(500, "job"))
		}
		job["latestOperationName"] = verifyRunName
		if job["status"] == nil {
			job["status"] = "ENABLED"
		}
		if mode == "dr-job-disabled" {
			job["status"] = "DISABLED"
		}
		return reply(200, job)
	case r.URL.Host == "storage.googleapis.com" && r.Method == http.MethodGet && strings.HasPrefix(path, "/storage/v1/b/") && strings.HasSuffix(path, "/o") && r.URL.Query().Get("prefix") != "":
		prefix := r.URL.Query().Get("prefix")
		items := []any{map[string]any{"name": prefix + "ctrldb-base.tar", "size": "4096", "crc32c": "AAAAAA==", "timeCreated": now.Add(-2 * time.Hour).Format(time.RFC3339Nano)}}
		// The DR bucket is the second listing of the run.
		p.mu.Lock()
		listings := 0
		for _, call := range p.calls {
			if strings.HasPrefix(call, "GET storage.googleapis.com/storage/v1/b/") && strings.HasSuffix(call, "/o") {
				listings++
			}
		}
		p.mu.Unlock()
		if mode == "dr-object-missing" && listings%2 == 0 {
			items = []any{}
		}
		return reply(200, map[string]any{"kind": "storage#objects", "items": items})
	case r.URL.Host == "monitoring.googleapis.com" && r.Method == http.MethodGet && strings.HasSuffix(path, "/timeSeries"):
		at := now.Add(-time.Minute)
		if mode == "heartbeat-stale" {
			at = now.Add(-2 * time.Hour)
		}
		return reply(200, map[string]any{"timeSeries": []any{map[string]any{"points": []any{map[string]any{"interval": map[string]any{"endTime": at.Format(time.RFC3339Nano)}}}}}})
	case r.URL.Host == "monitoring.googleapis.com" && r.Method == http.MethodGet && strings.HasSuffix(path, "/alertPolicies"):
		if mode == "policies-denied" {
			return reply(403, compositeGoogleError(403, "permission denied"))
		}
		res, err := p.base.RoundTrip(r)
		if err != nil || res.StatusCode != 200 || (mode != "policy-deleted" && mode != "policy-disabled") {
			return res, err
		}
		raw, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		var list struct {
			AlertPolicies []map[string]any `json:"alertPolicies"`
		}
		if json.Unmarshal(raw, &list) != nil || len(list.AlertPolicies) < 2 {
			return reply(500, compositeGoogleError(500, "policies"))
		}
		if mode == "policy-deleted" {
			list.AlertPolicies = list.AlertPolicies[1:]
		} else {
			list.AlertPolicies[0]["enabled"] = false
		}
		return reply(200, list)
	}
	return p.base.RoundTrip(r)
}

// writes lists every request that could change provider state: anything but
// a read (a token exchange and policy or permission reads are reads).
func (p *verifyFollowUpProvider) writes() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for _, call := range p.calls {
		method, target, _ := strings.Cut(call, " ")
		if method == http.MethodGet || target == "oauth2.googleapis.com/token" || strings.HasSuffix(target, ":getIamPolicy") || strings.HasSuffix(target, ":troubleshoot") || strings.HasSuffix(target, "/testPermissions") {
			continue
		}
		out = append(out, call)
	}
	return out
}

// A completed apply through the composite, then provision verify: a healthy
// deployment verifies; each drift is reported as a failed check, and each
// unreadable record or provider answer refuses with a named step. Verify
// never writes to the provider.
func TestDeploymentVerifyAfterCompletedApplyThroughSDK(t *testing.T) {
	runDeploymentVerifySDK(t, nil)
}

// runDeploymentVerifySDK completes an apply, then calls speed (if any) before
// the verify cases, so only verify runs at the speed it sets.
func runDeploymentVerifySDK(t *testing.T, speed func(*testing.T)) {
	t.Helper()
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactoryWithApply(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-volume-enroll"}, func(t *testing.T, f deploymentApplySDKFixture) {
		result, _, err := runPublicApplyHostFixture(t, f, applyActivatedPeer(f.State.SDK), func() { seedApplyEscrowReadiness(t, f); seedApplyCompletion(t, f) })
		if err != nil || result.Completion == nil {
			t.Fatal("completed apply", err)
		}
		if speed != nil {
			speed(t)
		}
		c := f.Client
		records, err := readVerifyResources(f.Options.Directory, result.Completion.OperationID)
		if err != nil {
			t.Fatal("apply records", err)
		}
		provider := &verifyFollowUpProvider{base: c.googleIdentity.base, now: func() time.Time { return c.clock() }, firewalls: map[string]json.RawMessage{}}
		for _, firewall := range records.firewalls {
			provider.firewalls[firewall.resource.ID] = firewall.created
		}
		c.googleIdentity.base = provider
		before, err := os.ReadFile(f.Path)
		if err != nil {
			t.Fatal(err)
		}
		options := VerifyOptions{Directory: f.Options.Directory, ApplyOperationID: result.Completion.OperationID}
		run := func(mode string) (DeploymentVerification, error) {
			provider.mu.Lock()
			provider.mode = mode
			provider.mu.Unlock()
			if mode == "heartbeat-stale" {
				// A missing fresh heartbeat is pending while the deployment is
				// new; observe it an hour after completion instead.
				saved := c.clock
				c.clock = func() time.Time { return saved().Add(time.Hour) }
				defer func() { c.clock = saved }()
			}
			started := time.Now()
			v, err := c.VerifyDeployment(context.Background(), options)
			t.Log(mode, "verify elapsed:", time.Since(started), "dr:", v.DRCopy.State, v.DRCopy.Detail, "heartbeat:", v.Heartbeat.State, "alerts:", v.Alerts.State, v.Alerts.Detail, "firewalls:", v.Firewalls.State, v.Firewalls.Detail, "backup tags:", v.BackupTags.State, v.BackupTags.Detail, "err:", err)
			return v, err
		}
		v, err := run("healthy")
		if err != nil || !v.Verified() {
			t.Fatal("healthy deployment not verified", err)
		}
		for mode, failed := range map[string]func(DeploymentVerification) bool{
			"policy-deleted": func(v DeploymentVerification) bool {
				return v.Alerts.State == "failed" && v.DRCopy.State == "verified" && v.Heartbeat.State == "verified"
			},
			"policy-disabled": func(v DeploymentVerification) bool {
				return v.Alerts.State == "failed" && strings.Contains(v.Alerts.Detail, "disabled")
			},
			"dr-job-disabled": func(v DeploymentVerification) bool {
				return v.DRCopy.State == "failed" && strings.Contains(v.DRCopy.Detail, "not enabled")
			},
			"dr-run-failed": func(v DeploymentVerification) bool {
				return v.DRCopy.State == "failed" && strings.Contains(v.DRCopy.Detail, "FAILED")
			},
			"dr-object-missing": func(v DeploymentVerification) bool {
				return v.DRCopy.State == "failed" && strings.Contains(v.DRCopy.Detail, "missing or different")
			},
			"firewall-deleted": func(v DeploymentVerification) bool {
				return v.Firewalls.State == "failed" && strings.Contains(v.Firewalls.Detail, "is missing") && v.BackupTags.State == "verified"
			},
			"firewall-opened": func(v DeploymentVerification) bool {
				return v.Firewalls.State == "failed" && strings.Contains(v.Firewalls.Detail, "differs")
			},
			"tag-binding-removed": func(v DeploymentVerification) bool {
				return v.BackupTags.State == "failed" && strings.Contains(v.BackupTags.Detail, "no longer has its backup tag binding") && v.Firewalls.State == "verified"
			},
		} {
			v, err := run(mode)
			if err != nil || !v.Failed() || v.Verified() || !failed(v) {
				t.Fatal("drift not reported", mode, err)
			}
		}
		for mode, step := range map[string]string{"policies-denied": "alert policies read", "dr-run-denied": "DR copy run read", "firewalls-denied": "firewall read", "tag-bindings-denied": "backup tag bindings read"} {
			if _, err := run(mode); !errors.Is(err, errDeploymentVerify) || !strings.HasSuffix(err.Error(), ": "+step) {
				t.Fatal("unreadable provider answer not refused with its step", mode, err)
			}
		}
		record := filepath.Join(f.Options.Directory.Path(), "deployment-storage-admission-"+result.Completion.OperationID+".monitoring-installed.json")
		saved, err := os.ReadFile(record)
		if err != nil || os.Remove(record) != nil {
			t.Fatal("monitoring record", err)
		}
		if _, err := run("healthy"); !errors.Is(err, errDeploymentVerify) || !strings.HasSuffix(err.Error(), ": records > monitoring") {
			t.Fatal("missing record not refused with its step", err)
		}
		if err := os.WriteFile(record, saved, 0600); err != nil {
			t.Fatal(err)
		}
		// Last: it observes an hour after completion.
		if v, err := run("heartbeat-stale"); err != nil || v.Heartbeat.State != "failed" || v.Alerts.State != "verified" || v.DRCopy.State != "verified" {
			t.Fatal("stale heartbeat not reported", err)
		}
		if writes := provider.writes(); len(writes) != 0 {
			t.Fatal("verify wrote to the provider", writes)
		}
		// Read counters may change; no provider change (event) may happen.
		after, err := os.ReadFile(f.Path)
		var b, a storageFactorySDKState
		if err != nil || json.Unmarshal(before, &b) != nil || json.Unmarshal(after, &a) != nil || !slices.Equal(b.Events, a.Events) {
			t.Fatal("verify changed provider state", a.Events)
		}
		if b.Lock["generation"] != a.Lock["generation"] {
			t.Fatal("verify wrote the lock")
		}
	})
}
