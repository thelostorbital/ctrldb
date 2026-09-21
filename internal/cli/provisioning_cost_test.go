// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"path/filepath"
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
