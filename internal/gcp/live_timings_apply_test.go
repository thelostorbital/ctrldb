// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"slices"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
)

// The complete approved-deployment apply (control storage through closure and
// verified lock release) at live provider speeds and the production evidence
// lifetime. Every live attempt 96-100 failed inside this flow on a time window
// that instantly answering fixtures never exercised.
func TestApplyApprovedDeploymentWithLiveTimingsThroughSDK(t *testing.T) {
	withLiveTimings(t)
	// The apply takes most of an hour at about 1.5 s per provider call; the
	// guard leaves the plan's remaining budget for the failure diagnostics.
	saved := publicApplyHangGuard
	publicApplyHangGuard = 55 * time.Minute
	t.Cleanup(func() { publicApplyHangGuard = saved })
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactoryWithApply(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-volume-enroll"}, func(t *testing.T, f deploymentApplySDKFixture) {
		if f.Client.evidenceTTL != observation.MaxEvidenceLifetime || f.Client.pricingTTL != observation.MaxPricingEvidenceLifetime {
			t.Fatal("live timings must use the production evidence lifetimes", f.Client.evidenceTTL, f.Client.pricingTTL)
		}
		began := time.Now()
		result, reached, err := runPublicApplyHostFixture(t, f, applyActivatedPeer(f.State.SDK), func() { seedApplyEscrowReadiness(t, f); seedApplyCompletion(t, f) })
		t.Logf("live-timings apply took %s; reached %d stages", time.Since(began).Round(time.Second), len(reached))
		want := []string{"control storage", "environment ownership", "network, router, address and identities", "administrative firewall", "boot and data disks", "private VM", "host resource access", "signed host installation", "data volume", "host runtime", "credential escrow", "protected backup storage", "host metric grant", "controller enrollment", "initialization, protection and activation", "host metrics and alert policies", "independent DR copy", "application firewall", "closure and lock release"}
		if err != nil || !slices.Equal(result.Completed, want) || !slices.Equal(reached, want) || result.Completion == nil || result.Monitoring == nil || result.DRTransfer == nil || result.ApplicationFirewall == nil {
			t.Fatal("public completion", reached, result.Completed, err)
		}
		verifyApplyActivationRecords(t, f)
		verifyApplyCompletion(t, f, result)
	})
}
