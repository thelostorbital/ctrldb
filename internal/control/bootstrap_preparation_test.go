// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestBootstrapPreparationAndConfirmationBindExactEnvelope(t *testing.T) {
	t.Parallel()
	plan := fixturePlan(t)
	now := fixtureNow.Add(2 * time.Minute)
	envelope, err := PrepareBootstrapEnvelopeV2(plan, fixtureOperationID, fixtureAccount, plan.Plan().ProjectID, plan.DocumentHash(), now)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := json.Marshal(envelope)
	confirmation, err := NewBootstrapConfirmationV1(envelope, fixtureAccount, envelope.Project, envelope.EnvelopeSHA256, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateBootstrapConfirmationV1(confirmation, envelope, now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(confirmation)
	parsed, err := ParseBootstrapConfirmationV1(encoded)
	if err != nil || parsed != confirmation {
		t.Fatalf("round trip: %v", err)
	}
	after, _ := json.Marshal(envelope)
	if !bytes.Equal(before, after) || confirmation.EnvelopeSHA256 != envelope.EnvelopeSHA256 ||
		confirmation.ValidUntil != envelope.Approval.ValidUntil {
		t.Fatal("confirmation changed its envelope or deadline")
	}
	other, err := PrepareBootstrapEnvelopeV2(plan, "op-1111111111111111", fixtureAccount, envelope.Project, plan.DocumentHash(), now)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateBootstrapConfirmationV1(confirmation, other, now.Add(2*time.Second)); err == nil {
		t.Fatal("confirmation transferred to another operation")
	}
}

func TestBootstrapPreparationRequiresExplicitFreshPlanApproval(t *testing.T) {
	t.Parallel()
	plan := fixturePlan(t)
	for _, test := range []struct {
		name, account, project, hash string
		at                           time.Time
	}{
		{"wrong account", "other@example.invalid", plan.Plan().ProjectID, plan.DocumentHash(), fixtureNow},
		{"wrong project", fixtureAccount, "other-project", plan.DocumentHash(), fixtureNow},
		{"wrong hash", fixtureAccount, plan.Plan().ProjectID, strings.Repeat("0", 64), fixtureNow},
		{"plan id is not approval", fixtureAccount, plan.Plan().ProjectID, plan.Plan().PlanID, fixtureNow},
		{"zero clock", fixtureAccount, plan.Plan().ProjectID, plan.DocumentHash(), time.Time{}},
		{"regression", fixtureAccount, plan.Plan().ProjectID, plan.DocumentHash(), fixtureNow.Add(-time.Second)},
		{"observation expiry", fixtureAccount, plan.Plan().ProjectID, plan.DocumentHash(), plan.Binding().ValidUntil},
		{"permission expiry", fixtureAccount, plan.Plan().ProjectID, plan.DocumentHash(), plan.PermissionEvidence().ValidUntil},
		{"pricing expiry", fixtureAccount, plan.Plan().ProjectID, plan.DocumentHash(), plan.Pricing().ValidUntil},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := PrepareBootstrapEnvelopeV2(plan, fixtureOperationID, test.account, test.project, test.hash, test.at); err == nil {
				t.Fatal("invalid preparation accepted")
			}
		})
	}
}

func TestBootstrapConfirmationRejectsTamperingAndInvalidWindows(t *testing.T) {
	t.Parallel()
	envelope := fixtureEnvelopeV2(t)
	now := envelope.SealedAt.Add(time.Second)
	confirmation, err := NewBootstrapConfirmationV1(envelope, fixtureAccount, envelope.Project, envelope.EnvelopeSHA256, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{time.Time{}, now.Add(-time.Second), confirmation.ValidUntil, confirmation.ValidUntil.Add(time.Second)} {
		if err := ValidateBootstrapConfirmationV1(confirmation, envelope, at); err == nil {
			t.Fatalf("invalid confirmation time accepted: %s", at)
		}
	}
	for _, mutate := range []func(*BootstrapConfirmationV1){
		func(v *BootstrapConfirmationV1) { v.OperationID = "op-1111111111111111" },
		func(v *BootstrapConfirmationV1) { v.ConfirmedBy = "other@example.invalid" },
		func(v *BootstrapConfirmationV1) { v.EnvelopeSHA256 = strings.Repeat("0", 64) },
		func(v *BootstrapConfirmationV1) { v.ValidUntil = v.ValidUntil.Add(time.Second) },
		func(v *BootstrapConfirmationV1) { v.PlanDocumentSHA256 = strings.Repeat("0", 64) },
	} {
		changed := confirmation
		mutate(&changed)
		// A recomputed local hash must not bypass the cross-binding check.
		if _, err := sealBootstrapRecord(&changed); err != nil {
			t.Fatal(err)
		}
		if err := ValidateBootstrapConfirmationV1(changed, envelope, now); err == nil {
			t.Fatal("rehashed foreign confirmation accepted")
		}
	}
	tampered := envelope
	tampered.EnvelopeSHA256 = strings.Repeat("0", 64)
	if err := ValidateBootstrapPreparationV2(tampered, now); err == nil {
		t.Fatal("tampered envelope was silently resealed")
	}
	for _, test := range []struct{ account, project, hash string }{
		{"other@example.invalid", envelope.Project, envelope.EnvelopeSHA256},
		{fixtureAccount, "other-project", envelope.EnvelopeSHA256},
		{fixtureAccount, envelope.Project, strings.Repeat("0", 64)},
	} {
		if _, err := NewBootstrapConfirmationV1(envelope, test.account, test.project, test.hash, now); err == nil {
			t.Fatal("mismatched explicit confirmation accepted")
		}
	}
}

func TestBootstrapConfirmationStrictCanonicalInput(t *testing.T) {
	t.Parallel()
	envelope := fixtureEnvelopeV2(t)
	confirmation, err := NewBootstrapConfirmationV1(envelope, fixtureAccount, envelope.Project, envelope.EnvelopeSHA256, envelope.SealedAt)
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(confirmation)
	for _, raw := range [][]byte{
		nil, []byte("null"), []byte("{}"), append(bytes.Clone(encoded), '\n'),
		append(bytes.Clone(encoded), encoded...),
		bytes.Replace(encoded, []byte(`"schema":`), []byte(`"extra":true,"schema":`), 1),
		bytes.Replace(encoded, []byte(`"schema":`), []byte(`"schema":"duplicate","schema":`), 1),
		bytes.Replace(encoded, []byte(`"project":`), []byte(`"Project":`), 1),
		bytes.Replace(encoded, []byte(fixtureAccount), []byte("other@example.invalid"), 1),
		bytes.Repeat([]byte(" "), MaxBootstrapConfirmationV1Bytes+1),
	} {
		if _, err := ParseBootstrapConfirmationV1(raw); err == nil {
			t.Fatal("invalid canonical confirmation accepted")
		}
	}
}

func TestStagedApprovalSeparatesStartWindowFromOperationLifetime(t *testing.T) {
	plan := fixturePermissionPlan(t, true)
	at := fixtureNow.Add(2 * time.Minute)
	envelope, err := PrepareBootstrapEnvelopeV2(plan, fixtureOperationID, fixtureAccount, fixtureProject, plan.DocumentHash(), at)
	if err != nil {
		t.Fatal(err)
	}
	if envelope.Approval.ValidUntil != plan.Plan().ExpiresAt {
		t.Fatal("staged approval not bounded by reviewed plan lifetime")
	}
	confirmation, err := NewBootstrapConfirmationV1(envelope, fixtureAccount, fixtureProject, envelope.EnvelopeSHA256, at)
	if err != nil {
		t.Fatal(err)
	}
	if !confirmation.ValidUntil.Before(envelope.Approval.ValidUntil) {
		t.Fatal("initial start window silently extended")
	}
	if err := ValidateBootstrapConfirmationV1(confirmation, envelope, confirmation.ValidUntil); err == nil {
		t.Fatal("expired start confirmation accepted")
	}
	if _, err := PrepareBootstrapEnvelopeV2(plan, fixtureOperationID, fixtureAccount, fixtureProject, plan.DocumentHash(), confirmation.ValidUntil); err == nil {
		t.Fatal("expired initial evidence approved")
	}
}
