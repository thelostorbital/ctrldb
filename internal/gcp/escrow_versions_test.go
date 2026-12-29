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

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
)

func escrowMetadataFixture(t *testing.T) (EscrowVersionRequest, host.EscrowConfiguration) {
	t.Helper()
	c := provisioningReadRequest(t).Configuration
	raw := bytes.Replace(c.Manifest().JSON(), []byte(`"secretPrefix":"ctrldb-staging"`), []byte(`"secretPrefix":"ctrldb-staging-escrow-"`), 1)
	doc, err := config.DecodeManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	c, err = config.ProvisioningConfigurationFromManifest(doc)
	if err != nil {
		t.Fatal(err)
	}
	desired, err := host.RenderProvisionedEscrow(c)
	if err != nil {
		t.Fatal(err)
	}
	request := EscrowVersionRequest{Configuration: c, StartedAt: fixedClock().Add(-time.Minute)}
	for _, secret := range desired.Secrets() {
		name := strings.Replace(secret.Name, "projects/example-project/", "projects/123456789/", 1) + "/versions/2"
		request.Versions = append(request.Versions, EscrowVersionClaim{secret.Key, name, strings.Repeat("a", 64)})
	}
	return request, desired
}

func escrowVersionListFixture(t *testing.T, claim EscrowVersionClaim) []map[string]any {
	t.Helper()
	return []map[string]any{{"name": strings.TrimSuffix(claim.Version, "2") + "1", "createTime": fixedClock().Add(-30 * time.Second).Format(time.RFC3339Nano), "state": "ENABLED", "etag": `"older-etag"`, "clientSpecifiedPayloadChecksum": true, "replicationStatus": map[string]any{"userManaged": map[string]any{"replicas": []any{map[string]any{"location": "us-central1"}}}}}, {"name": claim.Version, "createTime": fixedClock().Add(-10 * time.Second).Format(time.RFC3339Nano), "state": "ENABLED", "etag": `"current-etag"`, "clientSpecifiedPayloadChecksum": true, "replicationStatus": map[string]any{"userManaged": map[string]any{"replicas": []any{map[string]any{"location": "us-central1"}}}}}}
}

func escrowTestJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestEscrowVersionMetadataChecksOriginalEnabledVersionWithoutValueAccess(t *testing.T) {
	request, desired := escrowMetadataFixture(t)
	target, claim := desired.Secrets()[0], request.Versions[0]
	items := escrowVersionListFixture(t, claim)
	got, err := parseEscrowVersions(escrowTestJSON(t, items), target, "123456789", desired.ReplicationRegions(), claim, request.StartedAt, fixedClock())
	if err != nil || got.Version != claim.Version || got.HostReportedSHA256 != claim.HostReportedSHA256 || len(got.InventorySHA256) != 64 {
		t.Fatal("valid metadata refused", err)
	}
	items[0], items[1] = items[1], items[0]
	reordered, err := parseEscrowVersions(escrowTestJSON(t, items), target, "123456789", desired.ReplicationRegions(), claim, request.StartedAt, fixedClock())
	if err != nil || reordered != got {
		t.Fatal("provider order changed evidence", err)
	}
	claim.Version = strings.Replace(claim.Version, "projects/123456789/", "projects/example-project/", 1)
	alias, err := parseEscrowVersions(escrowTestJSON(t, items), target, "123456789", desired.ReplicationRegions(), claim, request.StartedAt, fixedClock())
	if err != nil || alias != got {
		t.Fatal("verified project mapping rejected", err)
	}
	// Controller never claims to independently verify this host-reported hash.
	claim.HostReportedSHA256 = strings.Repeat("b", 64)
	other, err := parseEscrowVersions(escrowTestJSON(t, items), target, "123456789", desired.ReplicationRegions(), claim, request.StartedAt, fixedClock())
	if err != nil || other.HostReportedSHA256 != claim.HostReportedSHA256 || other.InventorySHA256 != got.InventorySHA256 {
		t.Fatal("host claim confused with provider payload proof")
	}
}

func TestEscrowVersionMetadataRejectsMissingDriftAndAmbiguity(t *testing.T) {
	request, desired := escrowMetadataFixture(t)
	target, claim := desired.Secrets()[0], request.Versions[0]
	for _, fault := range []string{"empty", "foreign project", "foreign secret", "alias", "leading zero", "disabled", "destroyed", "unknown state", "missing checksum", "automatic", "missing replication", "wrong region", "duplicate region", "duplicate version", "newer enabled", "old creation", "future creation", "missing etag", "destroy time", "scheduled destruction", "unknown field", "duplicate key", "case key", "null", "trailing"} {
		t.Run(fault, func(t *testing.T) {
			items := escrowVersionListFixture(t, claim)
			switch fault {
			case "empty":
				items = nil
			case "foreign project":
				items[1]["name"] = strings.Replace(claim.Version, "123456789", "987654321", 1)
			case "foreign secret":
				items[1]["name"] = strings.Replace(claim.Version, "escrow-root", "escrow-other", 1)
			case "alias":
				items[1]["name"] = strings.TrimSuffix(claim.Version, "2") + "latest"
			case "leading zero":
				items[1]["name"] = strings.TrimSuffix(claim.Version, "2") + "02"
			case "disabled":
				items[1]["state"] = "DISABLED"
			case "destroyed":
				items[1]["state"] = "DESTROYED"
			case "unknown state":
				items[1]["state"] = "STATE_UNSPECIFIED"
			case "missing checksum":
				delete(items[1], "clientSpecifiedPayloadChecksum")
			case "automatic":
				items[1]["replicationStatus"] = map[string]any{"automatic": map[string]any{}}
			case "missing replication":
				delete(items[1], "replicationStatus")
			case "wrong region":
				items[1]["replicationStatus"] = map[string]any{"userManaged": map[string]any{"replicas": []any{map[string]any{"location": "europe-west1"}}}}
			case "duplicate region":
				items[1]["replicationStatus"] = map[string]any{"userManaged": map[string]any{"replicas": []any{map[string]any{"location": "us-central1"}, map[string]any{"location": "us-central1"}}}}
			case "duplicate version":
				items = append(items, items[1])
			case "newer enabled":
				items[0]["name"] = strings.TrimSuffix(claim.Version, "2") + "3"
			case "old creation":
				items[1]["createTime"] = request.StartedAt.Add(-time.Second).Format(time.RFC3339Nano)
			case "future creation":
				items[1]["createTime"] = fixedClock().Add(time.Second).Format(time.RFC3339Nano)
			case "missing etag":
				delete(items[1], "etag")
			case "destroy time":
				items[1]["destroyTime"] = fixedClock().Format(time.RFC3339Nano)
			case "scheduled destruction":
				items[1]["scheduledDestroyTime"] = fixedClock().Add(time.Hour).Format(time.RFC3339Nano)
			case "unknown field":
				items[1]["payload"] = "SYNTHETIC_SECRET"
			}
			raw := escrowTestJSON(t, items)
			switch fault {
			case "duplicate key":
				raw = bytes.Replace(raw, []byte(`"state":"ENABLED"`), []byte(`"state":"DISABLED","state":"ENABLED"`), 1)
			case "case key":
				raw = bytes.Replace(raw, []byte(`"name":`), []byte(`"Name":`), 1)
			case "null":
				raw = []byte(`null`)
			case "trailing":
				raw = append(raw, []byte(`[]`)...)
			}
			if got, err := parseEscrowVersions(raw, target, "123456789", desired.ReplicationRegions(), claim, request.StartedAt, fixedClock()); err == nil || got != (escrowVersionMetadata{}) {
				t.Fatal("invalid metadata accepted", fault)
			}
		})
	}
}

func TestEscrowConnectedMetadataObservationIsReadOnlyAndRejectsDrift(t *testing.T) {
	for _, fault := range []string{"none", "permission", "drift", "canceled", "expired", "bad receipt"} {
		t.Run(fault, func(t *testing.T) {
			request, desired := escrowMetadataFixture(t)
			client, sdk := testReadClient(t, "valid", 30*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			for i, target := range desired.Secrets() {
				items := escrowVersionListFixture(t, request.Versions[i])
				first := string(escrowTestJSON(t, items))
				if fault == "drift" && i == 0 {
					items[0]["state"] = "DISABLED"
				}
				name := strings.TrimPrefix(target.Name, "projects/example-project/secrets/")
				key := "secrets_versions_list_" + name
				scriptResponseSequence(t, sdk, key, first, string(escrowTestJSON(t, items)))
				if fault == "permission" && i == 0 {
					scriptResponse(t, sdk, key+".1", "", 1)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			if fault == "bad receipt" {
				request.Versions[0].Version = "projects/foreign-project/secrets/other/versions/1"
			}
			if fault == "expired" {
				calls := 0
				client.clock = func() time.Time {
					calls++
					if calls == 1 {
						return fixedClock()
					}
					return fixedClock().Add(2 * time.Minute)
				}
			}
			got, err := client.ObserveEscrowVersions(ctx, "operator@example.invalid", request)
			if fault != "none" {
				if err == nil || got.SHA256() != "" {
					t.Fatal("invalid observation accepted")
				}
			} else {
				if err != nil || !got.FreshAt(fixedClock()) || got.FreshAt(fixedClock().Add(time.Minute)) {
					t.Fatal("valid observation rejected", err)
				}
				data := got.JSON()
				data[0] = '!'
				if got.JSON()[0] != '{' || !bytes.Contains(got.JSON(), []byte(`"hostValuesVerified":false`)) || !bytes.Contains(got.JSON(), []byte(`"protectionVerified":false`)) {
					t.Fatal("mutable or overstated evidence")
				}
			}
			log, logErr := os.ReadFile(filepath.Join(sdk, "commands.log"))
			if fault == "canceled" || fault == "bad receipt" {
				if !os.IsNotExist(logErr) {
					t.Fatal("refused request dispatched provider")
				}
				return
			}
			if logErr != nil {
				t.Fatal(logErr)
			}
			for _, forbidden := range []string{"versions access", "versions add", "versions destroy", "versions disable", "--limit", "--filter="} {
				for _, line := range strings.Split(string(log), "\n") {
					if strings.HasPrefix(line, "secrets ") && strings.Contains(line, forbidden) {
						t.Fatal("unsafe escrow observation command")
					}
				}
			}
			if fault == "none" && strings.Count(string(log), "secrets versions list ") != 8 {
				t.Fatal("incomplete bracketed version reads")
			}
		})
	}
}

// Sanitized real SDK560 metadata shape. Automatic replication is intentionally
// unsupported for escrow; the changed userManaged variant below is synthetic.
func TestEscrowVersionCapturedAutomaticShapeIsRejected(t *testing.T) {
	raw, err := os.ReadFile("testdata/escrow-automatic-version-list.json")
	if err != nil {
		t.Fatal(err)
	}
	request, desired := escrowMetadataFixture(t)
	target, claim := desired.Secrets()[0], request.Versions[0]
	if _, err := parseEscrowVersions(raw, target, "123456789", desired.ReplicationRegions(), claim, request.StartedAt, fixedClock()); err == nil {
		t.Fatal("automatic replication accepted")
	}
	var items []map[string]any
	if json.Unmarshal(raw, &items) != nil {
		t.Fatal("captured shape invalid")
	}
	for _, item := range items {
		item["replicationStatus"] = map[string]any{"userManaged": map[string]any{"replicas": []any{map[string]any{"location": "us-central1"}}}}
	}
	if _, err := parseEscrowVersions(escrowTestJSON(t, items), target, "123456789", desired.ReplicationRegions(), claim, request.StartedAt, fixedClock()); err != nil {
		t.Fatal("other observed fields rejected", err)
	}
}
