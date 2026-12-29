// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/thelostorbital/ctrldb/internal/host"
	"strings"
	"testing"
	"time"
)

// Called with a claim obtained through the real authenticated SSH exchange.
func checkPublishedSecretClaim(t *testing.T, h *ApplicationHistory, claim ApplicationPublishedSecret) {
	t.Helper()
	now := time.Now().UTC()
	request, err := claim.secretRequest(h, now)
	if err != nil || len(request.EnabledVersions) != 2 || request.LatestVersion != request.EnabledVersions[1].Version || request.EnabledVersions[0].Version == request.LatestVersion {
		t.Fatal("publication did not retain two exact version identities", err)
	}
	data := claim.JSON()
	clear(data)
	if backupHash(claim.JSON()) != claim.SHA256() {
		t.Fatal("serialized publication aliases retained bytes")
	}
	var decoded ApplicationPublishedSecret
	if json.Unmarshal(claim.JSON(), &decoded) != nil { //nolint:staticcheck // Verify that public JSON cannot reconstruct the sealed value.
		t.Fatal("decode")
	}
	if _, err := decoded.secretRequest(h, now); err == nil {
		t.Fatal("JSON restored a sealed claim")
	}
	for _, fault := range []string{"empty", "digest", "schema", "history", "profile", "request", "publication", "previous", "same-version", "alias", "foreign", "key", "hash", "future-version", "early-version", "etag", "accepted", "historical", "unknown", "duplicate"} {
		t.Run("claim-"+fault, func(t *testing.T) {
			var record applicationPublishedSecretRecord
			if !canonicalGrowthRecord(claim.JSON(), &record) {
				t.Fatal("record")
			}
			switch fault {
			case "schema":
				record.Schema = "future"
			case "history":
				record.HistorySHA256 = strings.Repeat("f", 64)
			case "profile":
				record.Profile = "unrecognized"
			case "request":
				record.RequestSHA256 = strings.Repeat("0", 64)
			case "publication":
				record.PublicationSHA256 = "invalid"
			case "previous":
				record.PreviousVersion.SHA256 = strings.Repeat("f", 64)
			case "same-version":
				record.PublishedVersion.Version = record.PreviousVersion.Version
			case "alias":
				record.PublishedVersion.Version = strings.TrimSuffix(record.PublishedVersion.Version, "2") + "latest"
			case "foreign":
				record.PublishedVersion.Version = strings.Replace(record.PublishedVersion.Version, "/secrets/", "/secrets/foreign-", 1)
			case "key":
				record.PublishedVersion.Key = "foreign"
			case "hash":
				record.PublishedVersion.SHA256 = strings.Repeat("0", 64)
			case "future-version":
				record.PublishedVersion.AddedAt = record.AcceptedAt.Add(time.Second)
			case "early-version":
				record.PublishedVersion.AddedAt = record.PreviousVersion.AddedAt.Add(-time.Second)
			case "etag":
				record.PublishedVersion.Etag = "unquoted"
			case "accepted":
				record.AcceptedAt = now.Add(time.Hour)
			case "historical":
				record.HistoricalOnly = false
			}
			raw, err := json.Marshal(record)
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "empty":
				raw = nil
			case "unknown":
				raw = append([]byte(`{"unknown":true,`), raw[1:]...)
			case "duplicate":
				raw = append([]byte(`{"schema":"ApplicationPublishedSecretV1",`), raw[1:]...)
			}
			bad := ApplicationPublishedSecret{data: raw, digest: backupHash(raw)}
			if fault == "digest" {
				bad.digest = strings.Repeat("0", 64)
			}
			if _, err := bad.secretRequest(h, now); err == nil {
				t.Fatal("invalid claim accepted")
			}
		})
	}
}

func TestPublishedApplicationSecretAccessRefusesUnsealedInput(t *testing.T) {
	client := &ReadClient{clock: func() time.Time { return time.Now().UTC() }}
	if _, err := client.ObservePublishedApplicationSecretAccess(context.Background(), nil, ApplicationPublishedSecret{}); err == nil {
		t.Fatal("unsealed identity accepted")
	}
	var session *ApplicationRotationHost
	if _, err := session.PublishedSecret(); err == nil {
		t.Fatal("nil exchange accepted")
	}
}

func checkPublishedSecretProviderBoundary(t *testing.T, h *ApplicationHistory, claim ApplicationPublishedSecret) {
	t.Helper()
	now := time.Now().UTC()
	request, err := claim.secretRequest(h, now)
	if err != nil {
		t.Fatal(err)
	}
	desired, err := host.RenderProvisionedAccess(h.configuration)
	if err != nil {
		t.Fatal(err)
	}
	profile := desired.Profiles()[0]
	var record applicationPublishedSecretRecord
	if !canonicalGrowthRecord(claim.JSON(), &record) {
		t.Fatal("record")
	}
	for _, fault := range []string{"none", "missing-new", "old-disabled", "latest-old", "unsealed", "canceled", "changed-before", "changed-during"} {
		t.Run("provider-"+fault, func(t *testing.T) {
			client, sdk := testReadClient(t, "valid", 30*time.Second)
			client.clock = func() time.Time { return now }
			if os.Mkdir(filepath.Join(sdk, "responses"), 0700) != nil {
				t.Fatal("responses")
			}
			meta := escrowSinkFixture(request.Original)
			meta["labels"].(map[string]string)["purpose"] = "application"
			policy := escrowPolicyFixture(IAMCustomRoleName(desired.Project(), desired.RoleID()), desired.Writer())
			policy["bindings"] = append(policy["bindings"].([]any), map[string]any{"role": "roles/secretmanager.secretAccessor", "members": profile.Readers})
			oldRow := escrowVersionListFixture(t, request.EnabledVersions[0])[1]
			oldRow["createTime"] = record.PreviousVersion.AddedAt
			newRow := escrowVersionListFixture(t, request.EnabledVersions[1])[1]
			newRow["createTime"] = record.PublishedVersion.AddedAt
			rows := []any{oldRow, newRow}
			latest := newRow
			switch fault {
			case "missing-new":
				rows = []any{oldRow}
			case "old-disabled":
				oldRow["state"] = "DISABLED"
			case "latest-old":
				latest = oldRow
			}
			id := strings.Split(profile.Secret, "/")[3]
			scriptResponse(t, sdk, "secrets_describe_"+id, string(escrowTestJSON(t, meta)), 0)
			scriptResponse(t, sdk, "secrets_get-iam-policy_"+id, string(escrowTestJSON(t, policy)), 0)
			scriptResponse(t, sdk, "secrets_versions_list_"+id, string(escrowTestJSON(t, rows)), 0)
			scriptResponse(t, sdk, "secrets_versions_describe_latest", string(escrowTestJSON(t, latest)), 0)
			scriptResponse(t, sdk, "iam_roles_describe_"+desired.RoleID(), string(escrowTestJSON(t, escrowRoleFixture(t))), 0)
			probes, err := applicationSecretAccessProbes(request, h.source.number, now)
			if err != nil {
				t.Fatal(err)
			}
			common := commandContext{account: h.source.inputs.Account, project: desired.Project(), projectNumber: h.source.number}
			var responses []backupAccessSDKFixture
			for _, probe := range probes {
				response := backupAccessWire("CANNOT_ACCESS", "NOT_GRANTED", "NOT_DENIED")
				if probe.Expectation == backupAccessGranted {
					response = backupAccessWire("CAN_ACCESS", "GRANTED", "NOT_DENIED")
				}
				responses = append(responses, backupAccessSDKRow(t, common, probe.Probe, response))
			}
			installBackupAccessSDK(t, client, sdk, responses)
			scriptApplicationAllowStatic(t, sdk, applicationAllowAccessFixtures(t, string(escrowTestJSON(t, policy)), string(escrowTestJSON(t, escrowRoleFixture(t))), probes, false))
			mutate := func() {
				for name := range h.source.files {
					if os.WriteFile(filepath.Join(h.source.directory.Path(), name), []byte(`{}`), 0600) != nil {
						t.Fatal("change history")
					}
					break
				}
			}
			defer func() {
				for name, raw := range h.source.files {
					if os.WriteFile(filepath.Join(h.source.directory.Path(), name), raw, 0600) != nil {
						t.Fatal("restore history")
					}
				}
			}()
			if fault == "changed-before" {
				mutate()
			}
			if fault == "changed-during" {
				calls := 0
				client.clock = func() time.Time {
					calls++
					if calls == 5 {
						mutate()
					}
					return now
				}
			}
			input := claim
			if fault == "unsealed" {
				input = ApplicationPublishedSecret{}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			observed, err := client.ObservePublishedApplicationSecretAccess(ctx, h, input)
			if fault == "none" {
				if err != nil || !observed.FreshAt(now) || observed.SHA256() == "" || !observed.matchesPublished(h, claim, now) {
					t.Fatal("fresh published access refused", err)
				}
			} else if err == nil || observed.SHA256() != "" {
				t.Fatal("invalid publication access accepted", fault)
			}
			if fault == "unsealed" || fault == "canceled" || fault == "changed-before" {
				if _, err := os.Stat(filepath.Join(sdk, "commands.log")); !os.IsNotExist(err) {
					t.Fatal("invalid input reached provider")
				}
			}
		})
	}
}
