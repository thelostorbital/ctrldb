// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/isolation"
)

// HarnessFingerprints derives the complete HarnessStateV1 resource binding
// from a verified compiled plan. Callers cannot supply or override any of the
// digests persisted in the pending harness state.
func HarnessFingerprints(plan CompiledPlan) (isolation.HarnessResourceFingerprints, error) {
	if _, err := plan.CanonicalJSON(); err != nil {
		return isolation.HarnessResourceFingerprints{}, invalidCompiled("harness fingerprints plan")
	}
	resources := plan.DesiredResources()
	byID := make(map[string]DesiredResource, len(resources))
	for _, resource := range resources {
		byID[resource.ID] = resource
	}
	group := func(ids ...string) (string, error) {
		selected := make([]DesiredResource, len(ids))
		for index, id := range ids {
			resource, ok := byID[id]
			if !ok || resource.DesiredStateFingerprint == "" {
				return "", invalidCompiled("harness fingerprint resource")
			}
			selected[index] = resource
		}
		return harnessFingerprintJSON(selected)
	}
	network, err := group("test-network", "test-subnet", "test-router", "test-nat", "test-iap-firewall", "test-internal-firewall")
	if err != nil {
		return isolation.HarnessResourceFingerprints{}, err
	}
	accounts, err := group("test-operator-sa", "test-destructive-sa", "test-vm-sa", "test-wipe-sa")
	if err != nil {
		return isolation.HarnessResourceFingerprints{}, err
	}
	// The IAM digest intentionally includes the catalog version, all six
	// principals, all five role definitions, and every project, subnet, and
	// service-account binding. Hashing only the two mutation-role resources
	// would let support-role or binding drift retain a usable harness state.
	iam, err := harnessFingerprintJSON(plan.DesiredState().IAMIdentities)
	if err != nil {
		return isolation.HarnessResourceFingerprints{}, err
	}
	wipe, err := group("test-wipe-job")
	if err != nil {
		return isolation.HarnessResourceFingerprints{}, err
	}
	scheduler, err := group("test-wipe-scheduler")
	if err != nil {
		return isolation.HarnessResourceFingerprints{}, err
	}
	imageReference := plan.DesiredState().NightlyWipe.RunJob.ImageReference
	separator := strings.LastIndex(imageReference, "@sha256:")
	if separator < 0 {
		return isolation.HarnessResourceFingerprints{}, invalidCompiled("harness image reference")
	}
	digest := imageReference[separator+len("@sha256:"):]
	if len(digest) != sha256.Size*2 {
		return isolation.HarnessResourceFingerprints{}, invalidCompiled("harness image digest")
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return isolation.HarnessResourceFingerprints{}, invalidCompiled("harness image digest")
	}
	return isolation.HarnessResourceFingerprints{
		Network: network, RoleBindings: iam, ServiceAccounts: accounts,
		WipeJob: wipe, Scheduler: scheduler, Image: digest,
	}, nil
}

func harnessFingerprintJSON(value any) (string, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", invalidCompiled("harness fingerprint encoding")
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}
