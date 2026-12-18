// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// This fixture tests the snapshot evaluator, not the access-observation SDK
// boundary. The latter has separate connected provider tests.
func rotationSecretSnapshotFixture(t *testing.T, disabled bool) (ApplicationSecretStateRequest, string, applicationRotationSecretReads) {
	t.Helper()
	r, desired, profile, meta, policy, rows := applicationSecretFixture(t)
	old := rows[0]["name"].(string)
	rows[0]["etag"] = `"old-etag"`
	if !disabled {
		rows[0]["state"] = "ENABLED"
		r.EnabledVersions = append(r.EnabledVersions, EscrowVersionClaim{r.Original.Key, old, strings.Repeat("b", 64)})
	} else {
		rows[0]["etag"] = `"disabled-etag"`
	}
	versions := escrowTestJSON(t, rows)
	state, err := parseApplicationSecretState(escrowTestJSON(t, meta), escrowTestJSON(t, policy), versions, escrowTestJSON(t, rows[1]), desired, profile, r, "123456789", strings.Repeat("c", 64), fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	data := escrowTestJSON(t, map[string]any{"schema": "ApplicationSecretStateV1", "account": "operator@example.invalid", "projectNumber": "123456789", "configurationSHA256": desired.SHA256(), "profile": profile.Name, "state": state})
	metadata := ApplicationSecretStateObservation{data, backupHash(data), backupHash(escrowTestJSON(t, state)), fixedClock(), fixedClock().Add(time.Minute)}
	accessData := []byte(`{"synthetic":"access-evaluator-fixture"}`)
	access := ApplicationSecretAccessObservation{accessData, backupHash(accessData), metadata, fixedClock(), fixedClock().Add(time.Minute)}
	return r, old, applicationRotationSecretReads{
		identity: func(context.Context) (string, error) { return "123456789", nil },
		access:   func(context.Context) (ApplicationSecretAccessObservation, error) { return access, nil },
		versions: func(context.Context) ([]byte, error) { return bytes.Clone(versions), nil },
		permission: func(_ context.Context, target sdkIAMContextTarget) ([]byte, error) {
			row := backupAccessSDKRow(t, commandContext{account: target.Account, project: target.Project, projectNumber: target.ProjectNumber}, target.Probe, backupAccessWire("CAN_ACCESS", "GRANTED", "NOT_DENIED"))
			return []byte(row.Response), nil
		},
	}
}

func TestApplicationRotationSecretSnapshotRevalidation(t *testing.T) {
	for _, fault := range []string{"none", "disabled", "identity-error", "identity-drift", "access-error", "access-tamper", "inventory-drift", "inventory-error", "permission-error", "permission-denied", "permission-drift", "expired", "rollback", "canceled", "latest", "bad-state", "bad-profile"} {
		t.Run(fault, func(t *testing.T) {
			r, old, read := rotationSecretSnapshotFixture(t, fault == "disabled")
			state := "ENABLED"
			if fault == "disabled" {
				state = "DISABLED"
			}
			clock := fixedClock
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "identity-error":
				read.identity = func(context.Context) (string, error) { return "", errors.New("refused") }
			case "identity-drift":
				calls := 0
				read.identity = func(context.Context) (string, error) {
					calls++
					if calls > 1 {
						return "987654321", nil
					}
					return "123456789", nil
				}
			case "access-error":
				read.access = func(context.Context) (ApplicationSecretAccessObservation, error) {
					return ApplicationSecretAccessObservation{}, errors.New("refused")
				}
			case "access-tamper":
				base := read.access
				read.access = func(ctx context.Context) (ApplicationSecretAccessObservation, error) {
					a, e := base(ctx)
					a.data = []byte(`{}`)
					return a, e
				}
			case "inventory-drift":
				base := read.versions
				calls := 0
				read.versions = func(ctx context.Context) ([]byte, error) {
					raw, e := base(ctx)
					calls++
					if calls > 1 {
						raw = bytes.ReplaceAll(raw, []byte("old-etag"), []byte("other-etag"))
					}
					return raw, e
				}
			case "inventory-error":
				read.versions = func(context.Context) ([]byte, error) { return nil, errors.New("refused") }
			case "permission-error":
				read.permission = func(context.Context, sdkIAMContextTarget) ([]byte, error) { return nil, errors.New("refused") }
			case "permission-denied", "permission-drift":
				base := read.permission
				calls := 0
				read.permission = func(ctx context.Context, target sdkIAMContextTarget) ([]byte, error) {
					calls++
					if fault == "permission-denied" || calls > 2 {
						row := backupAccessSDKRow(t, commandContext{account: target.Account, project: target.Project, projectNumber: target.ProjectNumber}, target.Probe, backupAccessWire("CANNOT_ACCESS", "NOT_GRANTED", "NOT_DENIED"))
						return []byte(row.Response), nil
					}
					return base(ctx, target)
				}
			case "expired", "rollback":
				calls := 0
				clock = func() time.Time {
					calls++
					if calls > 1 {
						if fault == "expired" {
							return fixedClock().Add(time.Minute)
						}
						return fixedClock().Add(-time.Second)
					}
					return fixedClock()
				}
			case "canceled":
				cancel()
			case "latest":
				old = r.LatestVersion
			case "bad-state":
				state = "DESTROYED"
			case "bad-profile":
				r.Profile = "foreign"
			}
			got, err := observeApplicationRotationSecretSnapshot(ctx, "operator@example.invalid", r, old, state, clock, time.Minute, read)
			if fault != "none" && fault != "disabled" {
				if err == nil || got.fresh(fixedClock()) {
					t.Fatal("unsafe snapshot accepted")
				}
				return
			}
			if err != nil || !got.fresh(fixedClock()) || len(got.record.Permissions) != 2 {
				t.Fatal("valid snapshot refused", err)
			}
			if got.fresh(fixedClock().Add(time.Minute)) {
				t.Fatal("expired snapshot fresh")
			}
			got.record.PreviousState = "DESTROYED"
			if got.fresh(fixedClock()) {
				t.Fatal("edited record fresh")
			}
		})
	}
}

func TestApplicationRotationSecretDisableResponseAndReadback(t *testing.T) {
	r, old, read := rotationSecretSnapshotFixture(t, false)
	before, err := observeApplicationRotationSecretSnapshot(context.Background(), "operator@example.invalid", r, old, "ENABLED", fixedClock, time.Minute, read)
	if err != nil {
		t.Fatal(err)
	}
	target, err := before.disableTarget(r, fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	row := before.record.Versions[0]
	row.State = "DISABLED"
	row.Etag = `"disabled-etag"`
	raw := escrowTestJSON(t, row)
	for _, fault := range []string{"none", "same-etag", "enabled", "destroyed", "other-version", "checksum", "created", "replication", "unknown", "duplicate", "trailing", "null"} {
		t.Run(fault, func(t *testing.T) {
			bad := row
			switch fault {
			case "same-etag":
				bad.Etag = target.Etag
			case "enabled":
				bad.State = "ENABLED"
			case "destroyed":
				bad.State = "DESTROYED"
			case "other-version":
				bad.Name = r.LatestVersion
			case "checksum":
				bad.Checksum = false
			case "created":
				bad.Created = bad.Created.Add(time.Second)
			case "replication":
				bad.Replication = escrowVersionWire{}.Replication
			}
			input := escrowTestJSON(t, bad)
			switch fault {
			case "unknown":
				input = append([]byte(`{"payload":"unexpected",`), input[1:]...)
			case "duplicate":
				input = append([]byte(`{"state":"DISABLED",`), input[1:]...)
			case "trailing":
				input = append(input, []byte(` {}`)...)
			case "null":
				input = []byte(`null`)
			}
			_, err := parseApplicationSecretDisabled(input, target, before.record.Versions[0], fixedClock())
			if (err == nil) != (fault == "none") {
				t.Fatal("wrong response acceptance", err)
			}
		})
	}
	disabled, err := parseApplicationSecretDisabled(raw, target, before.record.Versions[0], fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	afterRequest, _, afterReads := rotationSecretSnapshotFixture(t, true)
	after, err := observeApplicationRotationSecretSnapshot(context.Background(), "operator@example.invalid", afterRequest, old, "DISABLED", fixedClock, time.Minute, afterReads)
	if err != nil {
		t.Fatal(err)
	}
	if !applicationSecretDisableReadback(before, after, disabled, fixedClock()) {
		t.Fatal("valid readback refused")
	}
	for _, fault := range []string{"account", "project", "policy", "role", "latest", "missing", "other-row", "target-row", "unsealed"} {
		t.Run("readback-"+fault, func(t *testing.T) {
			bad := after
			bad.record.Versions = append([]escrowVersionWire(nil), after.record.Versions...)
			switch fault {
			case "account":
				bad.record.Account = "other@example.invalid"
			case "project":
				bad.record.ProjectNumber = "987654321"
			case "policy":
				bad.record.State.PolicySHA256 = strings.Repeat("d", 64)
			case "role":
				bad.record.State.RoleSHA256 = strings.Repeat("d", 64)
			case "latest":
				bad.record.State.LatestVersion = old
			case "missing":
				bad.record.Versions = bad.record.Versions[:1]
			case "other-row":
				bad.record.Versions[1].State = "DISABLED"
			case "target-row":
				bad.record.Versions[0].Etag = `"other-etag"`
			case "unsealed":
				bad.digest = ""
			}
			if fault != "unsealed" {
				bad.data, _ = json.Marshal(bad.record)
				bad.digest = backupHash(bad.data)
			}
			if applicationSecretDisableReadback(before, bad, disabled, fixedClock()) {
				t.Fatal("changed readback accepted")
			}
		})
	}
}

func TestApplicationRotationSecretSnapshotConnectedSDK(t *testing.T) {
	r, desired, profile, meta, policy, rows := applicationSecretFixture(t)
	rows[0]["state"] = "ENABLED"
	rows[0]["etag"] = `"old-etag"`
	old := rows[0]["name"].(string)
	r.EnabledVersions = append(r.EnabledVersions, EscrowVersionClaim{r.Original.Key, old, strings.Repeat("b", 64)})
	c, sdk := testReadClient(t, "valid", 30*time.Second)
	c.reuseIdentities()
	if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
		t.Fatal(err)
	}
	id := strings.Split(profile.Secret, "/")[3]
	scriptResponse(t, sdk, "secrets_describe_"+id, string(escrowTestJSON(t, meta)), 0)
	scriptResponse(t, sdk, "secrets_get-iam-policy_"+id, string(escrowTestJSON(t, policy)), 0)
	scriptResponse(t, sdk, "secrets_versions_list_"+id, string(escrowTestJSON(t, rows)), 0)
	scriptResponse(t, sdk, "secrets_versions_describe_latest", string(escrowTestJSON(t, rows[1])), 0)
	scriptResponse(t, sdk, "iam_roles_describe_"+desired.RoleID(), string(escrowTestJSON(t, escrowRoleFixture(t))), 0)
	probes, err := applicationSecretAccessProbes(r, "123456789", fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	common := commandContext{account: "operator@example.invalid", project: desired.Project(), projectNumber: "123456789"}
	var responses []backupAccessSDKFixture
	for _, p := range probes {
		response := backupAccessWire("CANNOT_ACCESS", "NOT_GRANTED", "NOT_DENIED")
		if p.Expectation == backupAccessGranted {
			response = backupAccessWire("CAN_ACCESS", "GRANTED", "NOT_DENIED")
		}
		responses = append(responses, backupAccessSDKRow(t, common, p.Probe, response))
	}
	parent := strings.Split(old, "/versions/")[0]
	var operatorRows []backupAccessSDKFixture
	for _, permission := range []string{"secretmanager.versions.disable", "secretmanager.versions.enable"} {
		p := IAMProbe{StepID: "application-rotation-secret-disable", Principal: common.account, Permission: permission, Expected: IAMDecisionGranted, ResourceName: old, FullResourceName: "//secretmanager.googleapis.com/" + parent, ResourceService: "secretmanager.googleapis.com", ResourceType: "secretmanager.googleapis.com/SecretVersion"}
		operatorRows = append(operatorRows, backupAccessSDKRow(t, common, p, backupAccessWire("CAN_ACCESS", "GRANTED", "NOT_DENIED")))
	}
	installBackupAccessSDK(t, c, sdk, append(responses, operatorRows...))
	scriptApplicationAllowStatic(t, sdk, applicationAllowAccessFixtures(t, string(escrowTestJSON(t, policy)), string(escrowTestJSON(t, escrowRoleFixture(t))), probes, false))
	for i := 0; i < 2; i++ {
		got, err := c.readApplicationRotationSecretSnapshot(context.Background(), common.account, r, old, "ENABLED")
		if err != nil || !got.fresh(fixedClock()) {
			log, _ := os.ReadFile(filepath.Join(sdk, "commands.log"))
			t.Fatal("connected snapshot", err, string(log))
		}
	}
	raw, err := os.ReadFile(filepath.Join(sdk, "commands.log"))
	if err != nil {
		t.Fatal(err)
	}
	log := string(raw)
	if strings.Count(log, "secrets versions list "+id) != 12 {
		t.Fatal("complete inventories were cached", log)
	}
	for _, forbidden := range []string{"versions access", "versions disable", "versions enable", "versions destroy"} {
		if strings.Contains(log, forbidden) {
			t.Fatal("read observation exercised mutation or payload access")
		}
	}
}
