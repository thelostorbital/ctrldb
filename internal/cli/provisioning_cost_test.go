// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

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
	compute := []byte(`{"planSha256":"same","subtotalMicros":1000000,"validUntil":"2026-09-01T12:02:00Z"}`)
	nat := []byte(`{"planSha256":"same","cost":{"subtotalMicros":96400},"validUntil":"2026-09-01T12:01:00Z"}`)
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
