// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

func TestClaimReaderRejectsDeferredRequirementsInCompleteProof(t *testing.T) {
	store, authorization := permissionClaimFixture(t)
	claim, err := store.CreateAndVerifyClaim(context.Background(), authorization)
	if err != nil {
		t.Fatal(err)
	}
	proof := claim.Record.PermissionEvidence
	proof.Deferred = []bootstrap.PermissionRequirement{proof.Grants[0].PermissionRequirement}
	proof.Revision = ""
	proof.Revision, err = hashCanonicalJSON(*proof)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := SealBootstrapPhaseClaimV1(claim.Record); err == nil {
		t.Fatal("complete claim proof admitted deferred requirements")
	}
}
