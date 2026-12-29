// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProvisioningBackupGrowthRejectsUndercoverageBeforeProvider(t *testing.T) {
	dir := t.TempDir()
	planPath := filepath.Join(dir, "plan.json")
	result := runCLI(t, Providers{Provisioning: planningCLIObserver(t, false), BootImage: planningImageObserver{}, BootMetadata: planningMetadataObserver{}}, fixedNow, "provision", "plan", "--manifest", provisioningCLIManifest(t), "--account", fixtureAccount, "--plan-out", planPath)
	if result.code != ExitOK {
		t.Fatal(result)
	}
	raw, err := os.ReadFile(planPath)
	if err != nil {
		t.Fatal(err)
	}
	var plan struct {
		DocumentSHA256 string `json:"documentSha256"`
	}
	if err := json.Unmarshal(raw, &plan); err != nil || plan.DocumentSHA256 == "" {
		t.Fatal("plan fixture", err)
	}
	for _, fault := range []string{"home-capacity", "dr-capacity", "home-writes", "dr-writes", "copy", "interval", "plan"} {
		t.Run(fault, func(t *testing.T) {
			buckets := []map[string]any{}
			for _, id := range []string{"audit", "control", "backup", "dr-backup"} {
				capacity, writes := 100, 4
				if (fault == "home-capacity" && id == "backup") || (fault == "dr-capacity" && id == "dr-backup") {
					capacity = 39
				}
				if (fault == "home-writes" && id == "backup") || (fault == "dr-writes" && id == "dr-backup") {
					writes = 3
				}
				buckets = append(buckets, map[string]any{"resourceId": id, "liveBytes": capacity, "noncurrentBytes": 0, "softDeletedBytes": 0, "classAOperations": writes, "classBOperations": 0})
			}
			storage, err := json.Marshal(map[string]any{"schema": "StorageForecastV1", "planSha256": plan.DocumentSHA256, "seconds": 60, "buckets": buckets})
			if err != nil {
				t.Fatal(err)
			}
			hash, seconds, copyBytes := plan.DocumentSHA256, 60, "40"
			if fault == "plan" {
				hash = strings.Repeat("f", 64)
			}
			if fault == "interval" {
				seconds = 61
			}
			if fault == "copy" {
				copyBytes = "39"
			}
			growth := fmt.Sprintf(`{"schema":"BackupGrowthForecastV1","planSha256":%q,"seconds":%d,"startingHomeBytes":10,"startingDRBytes":20,"baseBackupCount":2,"bytesPerBaseBackup":15,"pitrBytes":7,"otherNewBytes":3}`, hash, seconds)
			storagePath, growthPath := filepath.Join(dir, "storage.json"), filepath.Join(dir, "growth.json")
			if err := os.WriteFile(storagePath, storage, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(growthPath, []byte(growth), 0600); err != nil {
				t.Fatal(err)
			}
			got := runCLI(t, Providers{}, fixedNow, "provision", "cost", "--plan", planPath, "--account", fixtureAccount, "--gcloud", "/nonexistent/gcloud", "--seconds", "60", "--storage-forecast", storagePath, "--backup-growth-forecast", growthPath, "--dr-copy-bytes", copyBytes, "--json")
			if got.code != ExitPreconditionFailed || got.stdout != "" || !strings.Contains(got.stderr, "backup growth forecast requires matching") {
				t.Fatal(got)
			}
		})
	}
}

func TestProvisioningCostRejectsInvalidInputsBeforeProvider(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plan.json")
	result := runCLI(t, Providers{Provisioning: planningCLIObserver(t, false), BootImage: planningImageObserver{}, BootMetadata: planningMetadataObserver{}}, fixedNow, "provision", "plan", "--manifest", provisioningCLIManifest(t), "--account", fixtureAccount, "--plan-out", path)
	if result.code != ExitOK {
		t.Fatal(result)
	}
	for _, tc := range []struct {
		account string
		at      time.Time
	}{{"other@example.invalid", fixedNow}, {fixtureAccount, fixedNow.Add(time.Hour)}} {
		got := runCLI(t, Providers{}, tc.at, "provision", "cost", "--plan", path, "--account", tc.account, "--gcloud", "/nonexistent/gcloud", "--seconds", "60", "--json")
		if got.code != ExitPreconditionFailed || got.stdout != "" {
			t.Fatal(got)
		}
	}
	for _, args := range [][]string{
		{"provision", "cost"},
		{"provision", "cost", "--plan", path, "--account", fixtureAccount, "--gcloud", "/nonexistent/gcloud", "--seconds", "59"},
		{"provision", "cost", "--plan", path, "--account", fixtureAccount, "--seconds", "60"},
	} {
		if got := runCLI(t, Providers{}, fixedNow, args...); got.code != ExitUsage || got.stdout != "" {
			t.Fatal(got)
		}
	}
}

func TestPricingClockPreservesAcquisitionPrecision(t *testing.T) {
	at := fixedNow.Add(456 * time.Millisecond)
	run := invocation{environment: Environment{Now: func() time.Time { return at }}}
	got, err := run.costTime(fixedNow.Add(123 * time.Millisecond))
	if err != nil || !got.Equal(at) {
		t.Fatal("pricing clock lost precision", got, err)
	}
	if _, err := run.costTime(at.Add(time.Nanosecond)); err == nil {
		t.Fatal("subsecond rollback accepted")
	}
	run.environment.Now = func() time.Time { return time.Time{} }
	if _, err := run.costTime(time.Time{}); err == nil {
		t.Fatal("zero clock accepted")
	}
}

func TestProvisioningCostRejectsPartialNATAssumptionsBeforeProvider(t *testing.T) {
	base := []string{"provision", "cost", "--plan", "/missing/plan", "--account", fixtureAccount, "--gcloud", "/nonexistent/gcloud", "--seconds", "60"}
	for _, flags := range [][]string{
		{"--nat-assigned-vms", "1"},
		{"--nat-external-ips", "-1"},
		{"--nat-assigned-vms", "1", "--nat-external-ips", "1", "--nat-inbound-bytes", "0"},
		{"--nat-assigned-vms", "0", "--nat-external-ips", "1", "--nat-inbound-bytes", "0", "--nat-outbound-bytes", "0"},
		{"--nat-assigned-vms", "33", "--nat-external-ips", "1", "--nat-inbound-bytes", "0", "--nat-outbound-bytes", "0"},
		{"--nat-assigned-vms", "1", "--nat-external-ips", "0", "--nat-inbound-bytes", "0", "--nat-outbound-bytes", "0"},
	} {
		args := append(append([]string{}, base...), flags...)
		got := runCLI(t, Providers{}, fixedNow, args...)
		if got.code != ExitUsage || got.stdout != "" {
			t.Fatal(got)
		}
	}
}
func TestProvisioningCombinedCostPreservesLimitsAndRefusesOverflow(t *testing.T) {
	compute := []byte(`{"planSha256":"same","subtotalMicros":1000000,"validUntil":"2026-09-01T12:02:00Z","completeDeploymentEstimate":false,"seconds":3600}`)
	nat := []byte(`{"planSha256":"same","cost":{"subtotalMicros":96400,"usage":{"seconds":3600}},"validUntil":"2026-09-01T12:01:00Z","completeDeploymentEstimate":false}`)
	var out bytes.Buffer
	run := invocation{stdout: &out}
	if code := run.writeProvisioningCombinedCost(compute, nat, 3600, true); code != ExitOK {
		t.Fatal(code)
	}
	var wire struct {
		Subtotal int64  `json:"subtotalMicros"`
		Until    string `json:"validUntil"`
		Complete bool   `json:"completeDeploymentEstimate"`
		Scope    string
		Compute  json.RawMessage `json:"computeAndDisks"`
		NAT      json.RawMessage `json:"publicNAT"`
	}
	if err := json.Unmarshal(out.Bytes(), &wire); err != nil {
		t.Fatal(err)
	}
	if wire.Subtotal != 1096400 || wire.Until != "2026-09-01T12:01:00Z" || wire.Complete || wire.Scope != "compute-disks-and-public-nat-only" || len(wire.Compute) == 0 || len(wire.NAT) == 0 {
		t.Fatal("lost subtotal/evidence/deadline", out.String())
	}
	out.Reset()
	if code := run.writeProvisioningCombinedCost(compute, nat, 3600, false); code != ExitOK || !strings.Contains(out.String(), "cannot authorize apply") || !strings.Contains(out.String(), "forecast assumptions") {
		t.Fatal(code, out.String())
	}
	for _, bad := range []string{
		`{"planSha256":"other","cost":{"subtotalMicros":1}}`,
		`{"planSha256":"same","cost":{"subtotalMicros":9223372036854775807}}`,
		`{"planSha256":"same","cost":{"subtotalMicros":-1}}`,
		`{`,
	} {
		out.Reset()
		if code := run.writeProvisioningCombinedCost(compute, []byte(bad), 3600, true); code != ExitError || out.Len() != 0 {
			t.Fatal("partial output", code, out.String())
		}
	}
}

func TestProvisioningCostRejectsStorageForecastBeforeProvider(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plan.json")
	result := runCLI(t, Providers{Provisioning: planningCLIObserver(t, false), BootImage: planningImageObserver{}, BootMetadata: planningMetadataObserver{}}, fixedNow, "provision", "plan", "--manifest", provisioningCLIManifest(t), "--account", fixtureAccount, "--plan-out", path)
	if result.code != ExitOK {
		t.Fatal(result)
	}
	for _, raw := range []string{`{}`, `{"schema":"StorageForecastV1","seconds":60,"buckets":[]}`, `{"unknown":true}`} {
		forecastPath := filepath.Join(t.TempDir(), "forecast.json")
		if err := os.WriteFile(forecastPath, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		got := runCLI(t, Providers{}, fixedNow, "provision", "cost", "--plan", path, "--account", fixtureAccount, "--gcloud", "/nonexistent/gcloud", "--seconds", "60", "--storage-forecast", forecastPath, "--json")
		if got.code != ExitPreconditionFailed || got.stdout != "" || !strings.Contains(got.stderr, "storage forecast must contain") {
			t.Fatal(got)
		}
	}
	got := runCLI(t, Providers{}, fixedNow, "provision", "cost", "--plan", path, "--account", fixtureAccount, "--gcloud", "/nonexistent/gcloud", "--seconds", "60", "--storage-forecast", "")
	if got.code != ExitUsage || got.stdout != "" {
		t.Fatal(got)
	}
}
func TestProvisioningStorageOutputPreservesComponentsAndLimits(t *testing.T) {
	compute := []byte(`{"planSha256":"same","subtotalMicros":1000000,"validUntil":"2026-09-01T12:02:00Z","completeDeploymentEstimate":false,"seconds":3600}`)
	storage := []byte(`{"planSha256":"same","subtotalMicros":123,"validUntil":"2026-09-01T12:00:30Z","completeDeploymentEstimate":false,"seconds":3600}`)
	nat := []byte(`{"planSha256":"same","cost":{"subtotalMicros":96400,"usage":{"seconds":3600}},"validUntil":"2026-09-01T12:01:00Z","completeDeploymentEstimate":false}`)
	var out bytes.Buffer
	run := invocation{stdout: &out}
	for _, n := range [][]byte{nil, nat} {
		out.Reset()
		if code := run.writeProvisioningStorageCost(compute, n, storage, nil, 3600, true); code != ExitOK {
			t.Fatal(code)
		}
		var receipt struct {
			Subtotal int64           `json:"subtotalMicros"`
			Until    string          `json:"validUntil"`
			Complete bool            `json:"completeDeploymentEstimate"`
			Storage  json.RawMessage `json:"storage"`
			NAT      json.RawMessage `json:"publicNAT"`
		}
		if err := json.Unmarshal(out.Bytes(), &receipt); err != nil {
			t.Fatal(err)
		}
		want := int64(1000123)
		if len(n) > 0 {
			want += 96400
		}
		var nested struct {
			Subtotal int64  `json:"subtotalMicros"`
			Plan     string `json:"planSha256"`
		}
		if err := json.Unmarshal(receipt.Storage, &nested); err != nil {
			t.Fatal(err)
		}
		if receipt.Subtotal != want || receipt.Until != "2026-09-01T12:00:30Z" || receipt.Complete || (nested.Subtotal != 123 || nested.Plan != "same") || (len(receipt.NAT) > 0) != (len(n) > 0) {
			t.Fatal(out.String())
		}
	}
	for _, bad := range []string{
		`{"planSha256":"other","subtotalMicros":1,"validUntil":"2026-09-01T12:01:00Z"}`,
		`{"planSha256":"same","subtotalMicros":9223372036854775807,"validUntil":"2026-09-01T12:01:00Z"}`,
		`{"planSha256":"same","subtotalMicros":-1,"validUntil":"2026-09-01T12:01:00Z"}`,
		`{}`, `{`,
	} {
		out.Reset()
		if code := run.writeProvisioningStorageCost(compute, nat, []byte(bad), nil, 3600, true); code != ExitError || out.Len() != 0 {
			t.Fatal("partial output", code, out.String())
		}
	}
	out.Reset()
	if code := run.writeProvisioningStorageCost(compute, nil, storage, nil, 3600, false); code != ExitOK || !strings.Contains(out.String(), "cannot authorize apply") {
		t.Fatal(code, out.String())
	}
}

func TestProvisioningCopyRequiresExplicitNonnegativeBytesAndStorage(t *testing.T) {
	base := []string{"provision", "cost", "--plan", "/missing/plan", "--account", fixtureAccount, "--gcloud", "/missing/gcloud", "--seconds", "60"}
	for _, flags := range [][]string{{"--dr-copy-bytes", "0"}, {"--storage-forecast", "/missing/forecast", "--dr-copy-bytes", "-1"}} {
		args := append(append([]string{}, base...), flags...)
		got := runCLI(t, Providers{}, fixedNow, args...)
		if got.code != ExitUsage || got.stdout != "" {
			t.Fatal(got)
		}
	}
}
func TestProvisioningCopyOutputAddsOnlyRequestedTransfer(t *testing.T) {
	compute := []byte(`{"planSha256":"same","subtotalMicros":100,"validUntil":"2026-09-01T12:02:00Z","completeDeploymentEstimate":false,"seconds":3600}`)
	storage := []byte(`{"planSha256":"same","subtotalMicros":200,"validUntil":"2026-09-01T12:01:00Z","completeDeploymentEstimate":false,"seconds":3600}`)
	copyCost := []byte(`{"planSha256":"same","subtotalMicros":20000,"validUntil":"2026-09-01T12:00:30Z","completeDeploymentEstimate":false,"seconds":3600}`)
	var out bytes.Buffer
	run := invocation{stdout: &out}
	if code := run.writeProvisioningStorageCost(compute, nil, storage, copyCost, 3600, true); code != ExitOK {
		t.Fatal(code)
	}
	var receipt struct {
		Subtotal int64           `json:"subtotalMicros"`
		Until    string          `json:"validUntil"`
		Copy     json.RawMessage `json:"backupCopy"`
		NAT      json.RawMessage `json:"publicNAT"`
		Complete bool            `json:"completeDeploymentEstimate"`
	}
	if err := json.Unmarshal(out.Bytes(), &receipt); err != nil || receipt.Subtotal != 20300 || receipt.Until != "2026-09-01T12:00:30Z" || len(receipt.Copy) == 0 || len(receipt.NAT) != 0 || receipt.Complete {
		t.Fatal(out.String(), err)
	}
	for _, bad := range []string{`{"planSha256":"other","subtotalMicros":1,"validUntil":"2026-09-01T12:00:30Z"}`, `{"planSha256":"same","subtotalMicros":9223372036854775807,"validUntil":"2026-09-01T12:00:30Z"}`} {
		out.Reset()
		if code := run.writeProvisioningStorageCost(compute, nil, storage, []byte(bad), 3600, true); code != ExitError || out.Len() != 0 {
			t.Fatal("partial copy output", code, out.String())
		}
	}
}

func TestProvisioningCostRequiresAllServiceAssumptions(t *testing.T) {
	base := []string{"provision", "cost", "--plan", "/missing/plan", "--account", fixtureAccount, "--gcloud", "/missing/gcloud", "--seconds", "60"}
	all := []string{"--log-ingested-bytes", "0", "--log-additional-retention-bytes", "0", "--secret-active-version-replicas", "0", "--secret-access-operations", "0", "--secret-rotation-notifications", "0"}
	for i := 0; i < len(all); i += 2 {
		flags := append(append([]string{}, all[:i]...), all[i+2:]...)
		if got := runCLI(t, Providers{}, fixedNow, append(append([]string{}, base...), flags...)...); got.code != ExitUsage || got.stdout != "" {
			t.Fatal("implicit usage default", got)
		}
		flags = append([]string{}, all...)
		flags[i+1] = "-1"
		if got := runCLI(t, Providers{}, fixedNow, append(append([]string{}, base...), flags...)...); got.code != ExitUsage {
			t.Fatal("negative usage", got)
		}
	}
	if got := runCLI(t, Providers{}, fixedNow, append(base, all...)...); got.code != ExitPreconditionFailed {
		t.Fatal("explicit zeros rejected before plan", got)
	}
}
func TestProvisioningServiceOutputIncludesOnlySelectedComponents(t *testing.T) {
	compute := []byte(`{"planSha256":"same","subtotalMicros":100,"validUntil":"2026-09-01T12:02:00Z","completeDeploymentEstimate":false,"seconds":60}`)
	services := []byte(`{"planSha256":"same","subtotalMicros":200,"validUntil":"2026-09-01T12:01:00Z","usage":{"accessOperations":10,"rotationNotifications":2,"seconds":60},"completeDeploymentEstimate":false}`)
	storage := []byte(`{"planSha256":"same","subtotalMicros":300,"validUntil":"2026-09-01T12:00:30Z","completeDeploymentEstimate":false,"seconds":60}`)
	for _, s := range [][]byte{nil, storage} {
		var out bytes.Buffer
		run := invocation{stdout: &out}
		if code := run.writeProvisioningStorageCost(compute, nil, s, nil, 60, true, services); code != ExitOK {
			t.Fatal(code)
		}
		var w struct {
			Schema   string
			Subtotal int64           `json:"subtotalMicros"`
			Complete bool            `json:"completeDeploymentEstimate"`
			Services json.RawMessage `json:"protectionServices"`
			Storage  json.RawMessage
			Until    string `json:"validUntil"`
		}
		if json.Unmarshal(out.Bytes(), &w) != nil || w.Schema != "PlannedInfrastructureAndServicesCostV1" || w.Complete || len(w.Services) == 0 || (len(w.Storage) > 0) != (s != nil) {
			t.Fatal("component scope", out.String())
		}
		var nested struct {
			Subtotal int64 `json:"subtotalMicros"`
			Usage    struct {
				Access    int64 `json:"accessOperations"`
				Rotations int64 `json:"rotationNotifications"`
			} `json:"usage"`
		}
		if json.Unmarshal(w.Services, &nested) != nil || nested.Subtotal != 200 || nested.Usage.Access != 10 || nested.Usage.Rotations != 2 {
			t.Fatal("pricing metadata lost to redaction", out.String())
		}
		want := int64(300)
		until := "2026-09-01T12:01:00Z"
		if s != nil {
			want += 300
			until = "2026-09-01T12:00:30Z"
		}
		if w.Subtotal != want || w.Until != until {
			t.Fatal("total/deadline", out.String())
		}
	}
	for _, bad := range []string{`{}`, `{"planSha256":"other","subtotalMicros":200,"validUntil":"2026-09-01T12:01:00Z"}`, `{"planSha256":"same","subtotalMicros":9223372036854775807,"validUntil":"2026-09-01T12:01:00Z"}`, `{"planSha256":"same","subtotalMicros":-1,"validUntil":"2026-09-01T12:01:00Z"}`} {
		var out bytes.Buffer
		run := invocation{stdout: &out}
		if code := run.writeProvisioningStorageCost(compute, nil, nil, nil, 60, true, []byte(bad)); code != ExitError || out.Len() != 0 {
			t.Fatal("partial output", code, out.String())
		}
	}
}

func TestProvisioningCostRequiresBothMonitoringAssumptions(t *testing.T) {
	base := []string{"provision", "cost", "--plan", "/missing/plan", "--account", fixtureAccount, "--gcloud", "/missing/gcloud", "--seconds", "60"}
	for _, flags := range [][]string{{"--monitoring-metric-bytes", "0"}, {"--monitoring-query-units", "0"}, {"--monitoring-metric-bytes", "-1", "--monitoring-query-units", "0"}, {"--monitoring-metric-bytes", "0", "--monitoring-query-units", "-1"}} {
		got := runCLI(t, Providers{}, fixedNow, append(append([]string{}, base...), flags...)...)
		if got.code != ExitUsage || got.stdout != "" {
			t.Fatal(got)
		}
	}
	got := runCLI(t, Providers{}, fixedNow, append(base, "--monitoring-metric-bytes", "0", "--monitoring-query-units", "0")...)
	if got.code != ExitPreconditionFailed {
		t.Fatal("explicit zero rejected before plan", got)
	}
}
func TestProvisioningMonitoringOutputKeepsCountsAndEarliestDeadline(t *testing.T) {
	compute := []byte(`{"planSha256":"same","subtotalMicros":100,"validUntil":"2026-09-01T12:02:00Z","completeDeploymentEstimate":false,"seconds":60}`)
	monitoring := []byte(`{"planSha256":"same","subtotalMicros":200,"validUntil":"2026-09-01T12:01:00Z","usage":{"metricBytes":800,"queryUnits":10,"seconds":60},"completeDeploymentEstimate":false}`)
	services := []byte(`{"planSha256":"same","subtotalMicros":300,"validUntil":"2026-09-01T12:00:30Z","completeDeploymentEstimate":false,"usage":{"seconds":60}}`)
	for _, svc := range [][]byte{nil, services} {
		var out bytes.Buffer
		run := invocation{stdout: &out}
		if code := run.writeProvisioningStorageCost(compute, nil, nil, nil, 60, true, svc, monitoring); code != ExitOK {
			t.Fatal(code)
		}
		var w struct {
			Schema     string
			Subtotal   int64  `json:"subtotalMicros"`
			Until      string `json:"validUntil"`
			Complete   bool   `json:"completeDeploymentEstimate"`
			Monitoring struct {
				Subtotal int64 `json:"subtotalMicros"`
				Usage    struct{ MetricBytes, QueryUnits int64 }
			}
		}
		if json.Unmarshal(out.Bytes(), &w) != nil || w.Schema != "PlannedInfrastructureAndServicesCostV1" || w.Complete || w.Monitoring.Subtotal != 200 || w.Monitoring.Usage.MetricBytes != 800 || w.Monitoring.Usage.QueryUnits != 10 {
			t.Fatal(out.String())
		}
		want, until := int64(300), "2026-09-01T12:01:00Z"
		if svc != nil {
			want, until = 600, "2026-09-01T12:00:30Z"
		}
		if w.Subtotal != want || w.Until != until {
			t.Fatal("lost sum/deadline", out.String())
		}
	}
	for _, bad := range []string{`{}`, `{"planSha256":"other","subtotalMicros":200,"validUntil":"2026-09-01T12:01:00Z"}`, `{"planSha256":"same","subtotalMicros":9223372036854775807,"validUntil":"2026-09-01T12:01:00Z"}`, `{"planSha256":"same","subtotalMicros":-1,"validUntil":"2026-09-01T12:01:00Z"}`} {
		var out bytes.Buffer
		run := invocation{stdout: &out}
		if code := run.writeProvisioningStorageCost(compute, nil, nil, nil, 60, true, nil, []byte(bad)); code != ExitError || out.Len() != 0 {
			t.Fatal("partial output", code, out.String())
		}
	}
}

func TestProvisioningCostRejectsArchiveForecastBeforeProvider(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plan.json")
	result := runCLI(t, Providers{Provisioning: planningCLIObserver(t, false), BootImage: planningImageObserver{}, BootMetadata: planningMetadataObserver{}}, fixedNow, "provision", "plan", "--manifest", provisioningCLIManifest(t), "--account", fixtureAccount, "--plan-out", path)
	if result.code != ExitOK {
		t.Fatal(result)
	}
	base := []string{"provision", "cost", "--plan", path, "--account", fixtureAccount, "--gcloud", "/missing/gcloud", "--seconds", "60", "--audit-archive-forecast"}
	if got := runCLI(t, Providers{}, fixedNow, append(append([]string{}, base...), "")...); got.code != ExitUsage || got.stdout != "" {
		t.Fatal(got)
	}
	file := filepath.Join(t.TempDir(), "forecast.json")
	if err := os.WriteFile(file, []byte(`{"schema":"AuditArchiveForecastV1","seconds":60}`), 0600); err != nil {
		t.Fatal(err)
	}
	got := runCLI(t, Providers{}, fixedNow, append(base, file)...)
	if got.code != ExitPreconditionFailed || got.stdout != "" || !strings.Contains(got.stderr, "audit Archive forecast must match") {
		t.Fatal(got)
	}
}
func TestProvisioningArchiveOutputPreservesScopeUsageAndEarliestDeadline(t *testing.T) {
	compute := []byte(`{"planSha256":"same","subtotalMicros":100,"validUntil":"2026-09-01T12:02:00Z","completeDeploymentEstimate":false,"seconds":60}`)
	archive := []byte(`{"planSha256":"same","subtotalMicros":200,"validUntil":"2026-09-01T12:01:00Z","usage":{"earlyDeletedBytes":100,"earlyDeleteRemainingSeconds":86400,"seconds":60},"completeDeploymentEstimate":false}`)
	var out bytes.Buffer
	run := invocation{stdout: &out}
	if code := run.writeProvisioningStorageCost(compute, nil, nil, nil, 60, true, nil, nil, archive); code != ExitOK {
		t.Fatal(code)
	}
	var w struct {
		Schema   string
		Subtotal int64  `json:"subtotalMicros"`
		Until    string `json:"validUntil"`
		Complete bool   `json:"completeDeploymentEstimate"`
		Archive  struct {
			Subtotal int64 `json:"subtotalMicros"`
			Usage    struct{ EarlyDeletedBytes, EarlyDeleteRemainingSeconds int64 }
		} `json:"auditArchive"`
	}
	if json.Unmarshal(out.Bytes(), &w) != nil || w.Schema != "PlannedInfrastructureAndServicesCostV1" || w.Complete || w.Subtotal != 300 || w.Until != "2026-09-01T12:01:00Z" || w.Archive.Subtotal != 200 || w.Archive.Usage.EarlyDeletedBytes != 100 || w.Archive.Usage.EarlyDeleteRemainingSeconds != 86400 {
		t.Fatal(out.String())
	}
	for _, bad := range []string{`{}`, `{"planSha256":"other","subtotalMicros":200,"validUntil":"2026-09-01T12:01:00Z"}`, `{"planSha256":"same","subtotalMicros":9223372036854775807,"validUntil":"2026-09-01T12:01:00Z"}`, `{"planSha256":"same","subtotalMicros":-1,"validUntil":"2026-09-01T12:01:00Z"}`} {
		out.Reset()
		if code := run.writeProvisioningStorageCost(compute, nil, nil, nil, 60, true, nil, nil, []byte(bad)); code != ExitError || out.Len() != 0 {
			t.Fatal("partial output", code)
		}
	}
}

func TestProvisioningInternetCostRejectsInvalidBytesBeforeProvider(t *testing.T) {
	for _, value := range []string{"-1", "9223372036854775808", "1.5"} {
		got := runCLI(t, Providers{}, fixedNow, "provision", "cost", "--plan", "/missing/plan", "--account", fixtureAccount, "--gcloud", "/nonexistent/gcloud", "--seconds", "60", "--internet-outbound-bytes", value)
		if got.code != ExitUsage || got.stdout != "" {
			t.Fatal(got)
		}
	}
}
func TestProvisioningInternetOutputIncludesMaximumAndEarliestDeadline(t *testing.T) {
	compute := []byte(`{"planSha256":"same","subtotalMicros":100,"validUntil":"2026-09-01T12:02:00Z","completeDeploymentEstimate":false,"seconds":3600}`)
	internet := []byte(`{"planSha256":"same","subtotalMicros":230000,"outboundBytes":1073741824,"validUntil":"2026-09-01T12:01:00Z","estimateBasis":"maximum-destination-charge-for-total-bytes","completeDeploymentEstimate":false,"seconds":3600}`)
	var out bytes.Buffer
	run := invocation{stdout: &out}
	if code := run.writeProvisioningStorageCost(compute, nil, nil, nil, 3600, true, nil, nil, nil, internet); code != ExitOK {
		t.Fatal(code)
	}
	var w struct {
		Subtotal int64  `json:"subtotalMicros"`
		Until    string `json:"validUntil"`
		Internet struct {
			Bytes int64  `json:"outboundBytes"`
			Basis string `json:"estimateBasis"`
		} `json:"premiumInternet"`
	}
	if err := json.Unmarshal(out.Bytes(), &w); err != nil || w.Subtotal != 230100 || w.Until != "2026-09-01T12:01:00Z" || w.Internet.Bytes != 1073741824 || w.Internet.Basis != "maximum-destination-charge-for-total-bytes" {
		t.Fatal("lost transfer assumptions", err)
	}
	for _, bad := range []string{strings.Replace(string(internet), "same", "other", 1), strings.Replace(string(internet), "230000", "9223372036854775807", 1)} {
		out.Reset()
		if code := run.writeProvisioningStorageCost(compute, nil, nil, nil, 3600, true, nil, nil, nil, []byte(bad)); code != ExitError || out.Len() != 0 {
			t.Fatal("invalid transfer yielded partial output", code)
		}
	}
}

func TestProvisioningInternetCannotExceedCombinedNATOutboundForecast(t *testing.T) {
	got := runCLI(t, Providers{}, fixedNow, "provision", "cost", "--plan", "/missing/plan", "--account", fixtureAccount, "--gcloud", "/nonexistent/gcloud", "--seconds", "60", "--internet-outbound-bytes", "2", "--nat-assigned-vms", "1", "--nat-external-ips", "1", "--nat-inbound-bytes", "0", "--nat-outbound-bytes", "1")
	if got.code != ExitUsage || got.stdout != "" {
		t.Fatal(got)
	}
}

func TestProvisioningCostRequiresAllNetworkLogAssumptions(t *testing.T) {
	base := []string{"provision", "cost", "--plan", "/missing/plan", "--account", fixtureAccount, "--gcloud", "/nonexistent/gcloud", "--seconds", "60"}
	for _, flags := range [][]string{{"--network-log-generated-bytes", "1"}, {"--network-log-generated-bytes", "1", "--network-log-stored-bytes", "0"}, {"--network-log-generated-bytes", "1", "--network-log-stored-bytes", "0", "--network-log-additional-retention-bytes", "-1"}} {
		args := append(append([]string{}, base...), flags...)
		got := runCLI(t, Providers{}, fixedNow, args...)
		if got.code != ExitUsage || got.stdout != "" {
			t.Fatal(got)
		}
	}
}
func TestProvisioningNetworkLogOutputPreservesExclusionAndCopies(t *testing.T) {
	compute := []byte(`{"planSha256":"same","subtotalMicros":100,"validUntil":"2026-09-01T12:02:00Z","completeDeploymentEstimate":false,"seconds":3600}`)
	logs := []byte(`{"planSha256":"same","subtotalMicros":734,"usage":{"seconds":3600,"generatedBytes":1048576,"storedBytes":2097152,"additionalRetentionBytes":0},"validUntil":"2026-09-01T12:01:00Z","completeDeploymentEstimate":false}`)
	var out bytes.Buffer
	run := invocation{stdout: &out}
	if code := run.writeProvisioningStorageCost(compute, nil, nil, nil, 3600, true, nil, nil, nil, nil, logs); code != ExitOK {
		t.Fatal(code)
	}
	var w struct {
		Subtotal int64  `json:"subtotalMicros"`
		Until    string `json:"validUntil"`
		Logs     struct {
			Usage struct {
				Generated int64 `json:"generatedBytes"`
				Stored    int64 `json:"storedBytes"`
			}
		} `json:"networkLogs"`
	}
	if err := json.Unmarshal(out.Bytes(), &w); err != nil || w.Subtotal != 834 || w.Until != "2026-09-01T12:01:00Z" || w.Logs.Usage.Generated != 1048576 || w.Logs.Usage.Stored != 2097152 {
		t.Fatal("lost network usage", err)
	}
	for _, bad := range []string{strings.Replace(string(logs), "same", "other", 1), strings.Replace(string(logs), "734", "9223372036854775807", 1)} {
		out.Reset()
		if code := run.writeProvisioningStorageCost(compute, nil, nil, nil, 3600, true, nil, nil, nil, nil, []byte(bad)); code != ExitError || out.Len() != 0 {
			t.Fatal("partial output", code)
		}
	}
}

func TestProvisioningCostRejectsComputeTransferForecastBeforeProvider(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plan.json")
	result := runCLI(t, Providers{Provisioning: planningCLIObserver(t, false), BootImage: planningImageObserver{}, BootMetadata: planningMetadataObserver{}}, fixedNow, "provision", "plan", "--manifest", provisioningCLIManifest(t), "--account", fixtureAccount, "--plan-out", path)
	if result.code != ExitOK {
		t.Fatal(result)
	}
	base := []string{"provision", "cost", "--plan", path, "--account", fixtureAccount, "--gcloud", "/missing/gcloud", "--seconds", "60", "--compute-transfer-forecast"}
	if got := runCLI(t, Providers{}, fixedNow, append(append([]string{}, base...), "")...); got.code != ExitUsage || got.stdout != "" {
		t.Fatal(got)
	}
	file := filepath.Join(t.TempDir(), "forecast.json")
	if err := os.WriteFile(file, []byte(`{"schema":"ComputeTransferForecastV1","seconds":60}`), 0600); err != nil {
		t.Fatal(err)
	}
	got := runCLI(t, Providers{}, fixedNow, append(base, file)...)
	if got.code != ExitPreconditionFailed || got.stdout != "" || !strings.Contains(got.stderr, "Compute transfer forecast must match") {
		t.Fatal(got)
	}
}

func TestProvisioningComputeTransferOutputIncludesScopeAndEarliestDeadline(t *testing.T) {
	compute := []byte(`{"planSha256":"same","subtotalMicros":100,"validUntil":"2026-09-01T12:02:00Z","completeDeploymentEstimate":false,"seconds":3600}`)
	transfer := []byte(`{"planSha256":"same","subtotalMicros":230000,"forecast":{"seconds":3600,"interzoneBytes":1073741824,"routes":[{"sourceRegion":"us-central1","destinationRegion":"us-east1","bytes":1024}]},"validUntil":"2026-09-01T12:01:00Z","completeDeploymentEstimate":false}`)
	var out bytes.Buffer
	run := invocation{stdout: &out}
	if code := run.writeProvisioningStorageCost(compute, nil, nil, nil, 3600, true, nil, nil, nil, nil, nil, transfer); code != ExitOK {
		t.Fatal(code)
	}
	var w struct {
		Subtotal int64  `json:"subtotalMicros"`
		Until    string `json:"validUntil"`
		Complete bool   `json:"completeDeploymentEstimate"`
		Transfer struct {
			Forecast struct {
				Seconds, InterzoneBytes int64
				Routes                  []struct {
					SourceRegion, DestinationRegion string
					Bytes                           int64
				}
			}
		} `json:"computeTransfer"`
	}
	if err := json.Unmarshal(out.Bytes(), &w); err != nil || w.Complete || w.Subtotal != 230100 || w.Until != "2026-09-01T12:01:00Z" || w.Transfer.Forecast.Seconds != 3600 || w.Transfer.Forecast.InterzoneBytes != 1073741824 || len(w.Transfer.Forecast.Routes) != 1 || w.Transfer.Forecast.Routes[0].Bytes != 1024 {
		t.Fatal("lost transfer assumptions", err)
	}
	for _, bad := range []string{strings.Replace(string(transfer), "same", "other", 1), strings.Replace(string(transfer), "230000", "9223372036854775807", 1)} {
		out.Reset()
		if code := run.writeProvisioningStorageCost(compute, nil, nil, nil, 3600, true, nil, nil, nil, nil, nil, []byte(bad)); code != ExitError || out.Len() != 0 {
			t.Fatal("partial output", code)
		}
	}
}

func TestProvisioningRestoreCostRequiresAllLifetimesAndNATCapacity(t *testing.T) {
	base := []string{"provision", "cost", "--plan", "/missing/plan", "--account", fixtureAccount, "--gcloud", "/missing/gcloud", "--seconds", "3600"}
	for _, flags := range [][]string{
		{"--restore-runs", "1"},
		{"--restore-runs", "1", "--restore-compute-seconds-per-run", "60"},
		{"--restore-runs", "1", "--restore-compute-seconds-per-run", "59", "--restore-disk-seconds-per-run", "60"},
		{"--restore-runs", "1", "--restore-compute-seconds-per-run", "120", "--restore-disk-seconds-per-run", "60"},
		{"--restore-runs", "1", "--restore-compute-seconds-per-run", "60", "--restore-disk-seconds-per-run", "60", "--nat-assigned-vms", "1", "--nat-external-ips", "1", "--nat-inbound-bytes", "0", "--nat-outbound-bytes", "0"},
	} {
		got := runCLI(t, Providers{}, fixedNow, append(append([]string{}, base...), flags...)...)
		if got.code != ExitUsage || got.stdout != "" {
			t.Fatal(got)
		}
	}
}
func TestProvisioningRestoreOutputRetainsUsageAndEarliestExpiry(t *testing.T) {
	compute := []byte(`{"planSha256":"same","subtotalMicros":100,"validUntil":"2026-09-01T12:02:00Z","completeDeploymentEstimate":false,"seconds":3600}`)
	restore := []byte(`{"planSha256":"same","subtotalMicros":200,"validUntil":"2026-09-01T12:01:00Z","usage":{"runs":2,"computeSecondsPerRun":300,"diskSecondsPerRun":600},"completeDeploymentEstimate":false,"seconds":3600}`)
	var out bytes.Buffer
	run := invocation{stdout: &out}
	if code := run.writeProvisioningStorageCost(compute, nil, nil, nil, 3600, true, nil, nil, nil, nil, nil, nil, restore); code != ExitOK {
		t.Fatal(code)
	}
	var w struct {
		Subtotal int64  `json:"subtotalMicros"`
		Until    string `json:"validUntil"`
		Restore  struct {
			Usage struct{ Runs, ComputeSecondsPerRun, DiskSecondsPerRun int64 }
		} `json:"restoreCapacity"`
	}
	if err := json.Unmarshal(out.Bytes(), &w); err != nil || w.Subtotal != 300 || w.Until != "2026-09-01T12:01:00Z" || w.Restore.Usage.Runs != 2 || w.Restore.Usage.ComputeSecondsPerRun != 300 || w.Restore.Usage.DiskSecondsPerRun != 600 {
		t.Fatal("lost restore assumptions", err)
	}
	for _, bad := range []string{strings.Replace(string(restore), "same", "other", 1), strings.Replace(string(restore), "200", "9223372036854775807", 1)} {
		out.Reset()
		if code := run.writeProvisioningStorageCost(compute, nil, nil, nil, 3600, true, nil, nil, nil, nil, nil, nil, []byte(bad)); code != ExitError || out.Len() != 0 {
			t.Fatal("partial output", code)
		}
	}
}

func TestProvisioningBackupGrowthRequiresStorageAndCopyForecasts(t *testing.T) {
	base := []string{"provision", "cost", "--plan", "/missing/plan", "--account", fixtureAccount, "--gcloud", "/missing/gcloud", "--seconds", "3600"}
	for _, flags := range [][]string{{"--backup-growth-forecast", ""}, {"--backup-growth-forecast", "/missing/growth"}, {"--backup-growth-forecast", "/missing/growth", "--storage-forecast", "/missing/storage"}} {
		got := runCLI(t, Providers{}, fixedNow, append(append([]string{}, base...), flags...)...)
		if got.code != ExitUsage || got.stdout != "" {
			t.Fatal(got)
		}
	}
}

func TestProvisioningCostOutputsRejectPartialOrMismatchedReceipts(t *testing.T) {
	for _, storageOutput := range []bool{false, true} {
		for _, asJSON := range []bool{false, true} {
			for _, fault := range []string{"short-compute", "short-nat", "missing-compute-amount", "missing-nat-amount", "missing-deadline", "missing-completeness", "complete", "foreign-plan", "overflow"} {
				compute := map[string]any{"planSha256": "same", "seconds": 3600, "subtotalMicros": 100, "completeDeploymentEstimate": false, "validUntil": "2026-09-01T12:02:00Z"}
				natCost := map[string]any{"subtotalMicros": 20, "usage": map[string]any{"seconds": 3600}}
				nat := map[string]any{"planSha256": "same", "cost": natCost, "completeDeploymentEstimate": false, "validUntil": "2026-09-01T12:01:00Z"}
				storage := []byte(`{"planSha256":"same","seconds":3600,"subtotalMicros":30,"completeDeploymentEstimate":false,"validUntil":"2026-09-01T12:01:00Z"}`)
				switch fault {
				case "short-compute":
					compute["seconds"] = 60
				case "short-nat":
					natCost["usage"] = map[string]any{"seconds": 60}
				case "missing-compute-amount":
					delete(compute, "subtotalMicros")
				case "missing-nat-amount":
					delete(natCost, "subtotalMicros")
				case "missing-deadline":
					delete(nat, "validUntil")
				case "missing-completeness":
					delete(nat, "completeDeploymentEstimate")
				case "complete":
					nat["completeDeploymentEstimate"] = true
				case "foreign-plan":
					nat["planSha256"] = "different"
				case "overflow":
					natCost["subtotalMicros"] = int64(9223372036854775807)
				}
				primary, err := json.Marshal(compute)
				if err != nil {
					t.Fatal(err)
				}
				secondary, err := json.Marshal(nat)
				if err != nil {
					t.Fatal(err)
				}
				var out bytes.Buffer
				run := invocation{stdout: &out}
				var code int
				if storageOutput {
					code = run.writeProvisioningStorageCost(primary, secondary, storage, nil, 3600, asJSON)
				} else {
					code = run.writeProvisioningCombinedCost(primary, secondary, 3600, asJSON)
				}
				if code != ExitError || out.Len() != 0 {
					t.Fatal("invalid cost output", fault, storageOutput, asJSON, code)
				}
			}
		}
	}
}

func TestProvisioningRestoreNATCoversFullLifetimesBeforeProvider(t *testing.T) {
	missingPlan := filepath.Join(t.TempDir(), "missing.json")
	for _, tc := range []struct {
		name               string
		runs, compute, vms int64
		valid              bool
	}{
		{"tail underpriced", 1, 7200, 2, false},
		{"tail covered", 1, 7200, 3, true},
		{"two runs exact", 2, 1800, 2, true},
		{"two runs short", 2, 1801, 2, false},
		{"explicit zero runs", 0, 60, 1, true},
		{"overflow", 9223372036854775807, 9223372036854775807, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := runCLI(t, Providers{}, fixedNow, "provision", "cost", "--plan", missingPlan, "--account", fixtureAccount, "--gcloud", "/nonexistent/gcloud", "--seconds", "3600",
				"--restore-runs", fmt.Sprint(tc.runs), "--restore-compute-seconds-per-run", fmt.Sprint(tc.compute), "--restore-disk-seconds-per-run", fmt.Sprint(tc.compute),
				"--nat-assigned-vms", fmt.Sprint(tc.vms), "--nat-external-ips", "1", "--nat-inbound-bytes", "0", "--nat-outbound-bytes", "0")
			if tc.valid {
				if got.code != ExitPreconditionFailed || !strings.Contains(got.stderr, "read deployment plan") || got.stdout != "" {
					t.Fatal("valid coverage rejected before plan read", got)
				}
			} else if got.code != ExitUsage || got.stdout != "" || !strings.Contains(got.stderr, "NAT assigned-VM time must cover") || strings.Contains(got.stderr, "read deployment plan") {
				t.Fatal("undercoverage reached plan/provider boundary or lacks explanation", got)
			}
		})
	}
}

func TestProvisioningAllComponentCostRequiresSharedCoverageBeforeIO(t *testing.T) {
	base := []string{"provision", "cost", "--plan", "/missing/plan", "--account", fixtureAccount, "--gcloud", "/missing/gcloud", "--seconds", "3600",
		"--storage-forecast", "/missing/storage", "--dr-copy-bytes", "1024",
		"--restore-runs", "1", "--restore-compute-seconds-per-run", "60", "--restore-disk-seconds-per-run", "60",
		"--compute-transfer-forecast", "/missing/transfer", "--audit-archive-forecast", "/missing/archive",
		"--network-log-generated-bytes", "0", "--network-log-stored-bytes", "0", "--network-log-additional-retention-bytes", "0",
		"--log-ingested-bytes", "0", "--log-additional-retention-bytes", "0", "--secret-active-version-replicas", "4", "--secret-access-operations", "0", "--secret-rotation-notifications", "0",
		"--monitoring-metric-bytes", "0", "--monitoring-query-units", "0",
		"--nat-assigned-vms", "2", "--nat-external-ips", "1", "--nat-inbound-bytes", "0", "--nat-outbound-bytes", "1024"}
	for _, flags := range [][]string{
		{"--internet-outbound-bytes", "1024"},
		{"--internet-outbound-bytes", "1023", "--backup-growth-forecast", "/missing/growth"},
	} {
		got := runCLI(t, Providers{}, fixedNow, append(append([]string{}, base...), flags...)...)
		if got.code != ExitUsage || got.stdout != "" || !strings.Contains(got.stderr, "all-component pricing requires") {
			t.Fatal("incomplete coverage reached file/provider access", got)
		}
	}
}

func TestProvisioningCostReviewRequiresMonthlyAllComponentInputsBeforeIO(t *testing.T) {
	for _, flag := range []string{"--review-out", "--approval"} {
		got := runCLI(t, Providers{}, fixedNow, "provision", "cost", "--plan", "/missing/plan", "--account", fixtureAccount, "--gcloud", "/missing/gcloud", "--seconds", "2592000", flag, "/missing/artifact")
		if got.code != ExitUsage || got.stdout != "" || !strings.Contains(got.stderr, "require --cost-month") {
			t.Fatal(flag, got)
		}
	}
}
