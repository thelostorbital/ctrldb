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
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/host"
)

// The real owner, native signed exchange, original history and controller
// journal come from the handover harness. Only provider reads/writes are replaced.
func checkRotationSecretDisableController(t *testing.T, h *ApplicationRotationHost, owner *control.DeploymentOwnership, approval control.DeploymentApproval, fault string) bool {
	t.Helper()
	s := h.state
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := prepareApplicationRotationSecretDisabling(ctx, s, nil, approval); err == nil || s.secretDisabling != nil {
		t.Fatal("missing owner reserved authority")
	}
	if _, err := prepareApplicationRotationSecretDisabling(ctx, s, owner, control.DeploymentApproval{}); err == nil || s.secretDisabling != nil {
		t.Fatal("missing approval reserved authority")
	}
	j, err := prepareApplicationRotationSecretDisabling(ctx, s, owner, approval)
	if err != nil {
		t.Fatal("prepare secret disable", err)
	}
	s.secretDisabling = j
	if len(j.records) != 1 || !j.check() {
		t.Fatal("missing durable intent")
	}
	if _, err := prepareApplicationRotationSecretDisabling(ctx, s, owner, approval); err == nil {
		t.Fatal("second preparation accepted")
	}
	report, err := s.retainedHandover(time.Now().UTC())
	if err != nil || report.Second == nil {
		t.Fatal("handover", err)
	}
	desired, err := host.RenderProvisionedAccess(j.request.Configuration)
	if err != nil {
		t.Fatal(err)
	}
	var profile host.AccessProfile
	for _, p := range desired.Profiles() {
		if p.Name == j.request.Profile {
			profile = p
		}
	}
	oldRow := escrowVersionListFixture(t, j.request.EnabledVersions[0])[1]
	newRow := escrowVersionListFixture(t, j.request.EnabledVersions[1])[1]
	oldRow["name"] = j.previous
	oldRow["createTime"] = report.Second.PreviousVersion.AddedAt
	oldRow["etag"] = `"old-etag"`
	newRow["name"] = j.request.LatestVersion
	newRow["createTime"] = report.Second.PublishedVersion.AddedAt
	newRow["etag"] = `"new-etag"`
	meta := escrowSinkFixture(j.request.Original)
	meta["labels"].(map[string]string)["purpose"] = "application"
	policy := escrowPolicyFixture(IAMCustomRoleName(desired.Project(), desired.RoleID()), desired.Writer())
	policy["bindings"] = append(policy["bindings"].([]any), map[string]any{"role": "roles/secretmanager.secretAccessor", "members": profile.Readers})
	calls, reads := 0, 0
	callbacks := applicationRotationSecretDisableCalls{
		snapshot: func(ctx context.Context, r ApplicationSecretStateRequest, old, state string) (applicationRotationSecretSnapshot, error) {
			reads++
			if fault == "grace-schedule-secret-disable-permission" {
				return applicationRotationSecretSnapshot{}, errors.New("permission refused")
			}
			if state == "DISABLED" {
				oldRow["state"] = "DISABLED"
				oldRow["etag"] = `"disabled-etag"`
				if fault == "grace-schedule-secret-disable-readback" {
					newRow["etag"] = `"changed-etag"`
				}
			}
			now := time.Now().UTC()
			rows := escrowTestJSON(t, []any{oldRow, newRow})
			parsed, e := parseApplicationSecretState(escrowTestJSON(t, meta), escrowTestJSON(t, policy), rows, escrowTestJSON(t, newRow), desired, profile, r, s.history.source.number, strings.Repeat("c", 64), now)
			if e != nil {
				t.Error("fixture secret metadata", e)
				return applicationRotationSecretSnapshot{}, e
			}
			raw := escrowTestJSON(t, map[string]any{"schema": "ApplicationSecretStateV1", "account": approval.Scope().Account, "projectNumber": s.history.source.number, "configurationSHA256": desired.SHA256(), "profile": profile.Name, "state": parsed})
			metadata := ApplicationSecretStateObservation{raw, backupHash(raw), backupHash(escrowTestJSON(t, parsed)), now, now.Add(time.Minute)}
			accessRaw := []byte(`{"synthetic":"controller-provider-fixture"}`)
			access := ApplicationSecretAccessObservation{accessRaw, backupHash(accessRaw), metadata, now, now.Add(time.Minute)}
			return observeApplicationRotationSecretSnapshot(ctx, approval.Scope().Account, r, old, state, func() time.Time { return now }, time.Minute, applicationRotationSecretReads{
				identity: func(context.Context) (string, error) { return s.history.source.number, nil },
				access:   func(context.Context) (ApplicationSecretAccessObservation, error) { return access, nil },
				versions: func(context.Context) ([]byte, error) { return rows, nil },
				permission: func(_ context.Context, target sdkIAMContextTarget) ([]byte, error) {
					row := backupAccessSDKRow(t, commandContext{account: target.Account, project: target.Project, projectNumber: target.ProjectNumber}, target.Probe, backupAccessWire("CAN_ACCESS", "GRANTED", "NOT_DENIED"))
					return []byte(row.Response), nil
				},
			})
		},
		disable: func(ctx context.Context, target sdkApplicationSecretDisableTarget) ([]byte, error) {
			calls++
			if ctx.Err() != nil || len(j.records) != 3 || !j.check() || target.Version != j.previous || target.Etag != `"old-etag"` {
				t.Error("provider dispatched before durable admission or with wrong identity")
				return nil, errors.New("invalid dispatch")
			}
			for _, slot := range []string{"intent", "admission", "dispatch"} {
				raw, e := os.ReadFile(j.path(slot))
				if e != nil || !json.Valid(raw) {
					t.Error("missing provider dispatch record", slot, e)
					return nil, errors.New("missing dispatch record")
				}
			}
			oldRow["state"] = "DISABLED"
			oldRow["etag"] = `"disabled-etag"`
			raw := escrowTestJSON(t, oldRow)
			if fault == "grace-schedule-secret-disable-canceled" {
				cancel()
			}
			if fault == "grace-schedule-secret-disable-ambiguous" {
				return raw, errors.New("transport ended after dispatch")
			}
			return raw, nil
		},
	}
	if fault == "grace-schedule-secret-disable-journal" {
		if os.WriteFile(j.path("intent"), []byte(`{}`), 0600) != nil {
			t.Fatal("tamper")
		}
	}
	if applicationRotationHealthCompleted(s, owner, approval, time.Now().UTC()) != nil {
		t.Fatal("incomplete disable admitted health checks")
	}
	copyBeforeDispatch := *j
	savedProfile := j.request.Profile
	j.request.Profile = "foreign"
	if j.matches(s, time.Now().UTC()) {
		t.Fatal("edited request matched")
	}
	j.request.Profile = savedProfile
	got, err := j.issue(ctx, callbacks)
	want := fault == "grace-schedule-secret-disable" || strings.HasPrefix(fault, "grace-schedule-secret-disable-health-")
	if (err == nil) != want {
		t.Fatalf("disable result %v records %d reads %d calls %d", err, len(j.records), reads, calls)
	}
	expectedCalls := 1
	if fault == "grace-schedule-secret-disable-journal" || fault == "grace-schedule-secret-disable-permission" {
		expectedCalls = 0
	}
	if calls != expectedCalls {
		t.Fatal("unsafe mutation count", calls)
	}
	if _, err := copyBeforeDispatch.issue(ctx, callbacks); err == nil || calls != expectedCalls {
		t.Fatal("pre-dispatch copy acquired authority")
	}
	copied := *j
	if _, err := j.issue(ctx, callbacks); err == nil {
		t.Fatal("repeat issue accepted")
	}
	if _, err := copied.issue(ctx, callbacks); err == nil || calls != expectedCalls {
		t.Fatal("copied journal retried")
	}
	if want {
		if len(j.records) != 5 || reads != 2 || !got.fresh(time.Now().UTC()) {
			t.Fatal("missing verified readback")
		}
		if applicationRotationHealthCompleted(s, owner, approval, time.Now().UTC()) != j {
			t.Fatal("verified completion did not admit health")
		}
		for _, invalid := range []string{"missing-completion", "future-completion", "digest", "request", "session", "owner", "approval"} {
			saved := *j
			checkOwner, checkApproval := owner, approval
			switch invalid {
			case "missing-completion":
				j.completedAt = time.Time{}
			case "future-completion":
				j.completedAt = time.Now().UTC().Add(time.Hour)
			case "digest":
				j.completionSHA = strings.Repeat("f", 64)
			case "request":
				j.requestSHA = strings.Repeat("f", 64)
			case "session":
				j.session = nil
			case "owner":
				checkOwner = nil
			case "approval":
				checkApproval = control.DeploymentApproval{}
			}
			if applicationRotationHealthCompleted(s, checkOwner, checkApproval, time.Now().UTC()) != nil {
				t.Fatal("invalid health admission", invalid)
			}
			*j = saved
		}
		healthCalls := 0
		healthCtx, cancelHealth := context.WithCancel(context.Background())
		defer cancelHealth()
		if fault == "grace-schedule-secret-disable-health-no-completion" {
			j.completedAt = time.Time{}
		}
		client := &http.Client{Transport: rotationHealthRoundTrip(func(r *http.Request) (*http.Response, error) {
			healthCalls++
			if r.URL.String() != s.request.Review.Lifecycle.HealthChecks[0].URL || r.Method != http.MethodGet || r.Header.Get("Authorization") != "" || applicationRotationHealthCompleted(s, owner, approval, time.Now().UTC()) != j {
				t.Error("health dispatched without exact reviewed completion")
			}
			if fault == "grace-schedule-secret-disable-health-cancel" {
				cancelHealth()
			}
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("must-not-retain")), Request: r}, nil
		})}
		s.mu.Unlock()
		health, err := h.observeApplicationHealth(healthCtx, owner, approval, client)
		s.mu.Lock()
		if strings.HasPrefix(fault, "grace-schedule-secret-disable-health-") {
			wantCalls := 0
			if fault == "grace-schedule-secret-disable-health-cancel" {
				wantCalls = 1
			}
			if err == nil || health.SHA256() != "" || !s.closed || healthCalls != wantCalls {
				t.Fatal("health refusal exposed evidence or dispatched unexpectedly", err, healthCalls)
			}
			return false
		}
		if err != nil || healthCalls != len(s.request.Review.Lifecycle.HealthChecks) || health.SHA256() == "" {
			t.Fatal("owned post-disable health", err, healthCalls)
		}
		var record applicationRotationHealthRecord
		if !canonicalGrowthRecord(health.JSON(), &record) || len(record.Ownership) == 0 || record.SecretDisableSHA256 != j.completionSHA || record.RequestSHA256 != j.requestSHA || record.StartedAt.Before(j.completedAt) || record.CompletedAt.Before(record.StartedAt) || len(record.Checks) != healthCalls || strings.Contains(string(health.JSON()), "must-not-retain") {
			t.Fatal("health evidence lost completion identity or included body")
		}
		original := health.SHA256()
		clear(health.JSON())
		if health.SHA256() != original {
			t.Fatal("health evidence aliases caller bytes")
		}
		return true
	}
	if !j.completedAt.IsZero() || j.completionSHA != "" {
		t.Fatal("failed disable retained health completion")
	}
	if expectedCalls == 1 && len(j.records) != 4 {
		t.Fatal("ambiguous effect not retained")
	}
	if _, ok := j.records["verified"]; ok {
		t.Fatal("failed effect marked verified")
	}
	return false
}

func TestApplicationSecretDisableRequiresControllerCustody(t *testing.T) {
	for _, client := range []*ReadClient{nil, {}} {
		if err := client.DisablePreviousApplicationSecret(context.Background(), nil, nil, control.DeploymentApproval{}); err == nil {
			t.Fatal("missing custody accepted")
		}
	}
}
