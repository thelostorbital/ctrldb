// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

func prepareNetworkT8(t *testing.T, script ...networkFakeStep) (*NetworkClient, *networkFake, NetworkTarget, controlT8Fixture) {
	t.Helper()
	plan := storageFixturePlan(t)
	envelope := verifiedClaimEnvelope(t, plan)
	now := plan.Plan().CreatedAt.Add(2 * time.Minute)
	preflight := verifiedClaimPreflight(t, now)
	claim := verifiedClaimForStep(t, plan, envelope, "t8-isolation-gate", preflight)
	client, fake := testNetworkClient(t, script...)
	client.clock = func() time.Time { return now }
	return client, fake, NetworkTarget{
		Account: storageTestAccount, Configuration: validHarnessConfiguration(t), Preflight: preflight,
	}, controlT8Fixture{envelope: envelope, claim: claim}
}

type controlT8Fixture struct {
	envelope control.BootstrapEnvelopeV2
	claim    control.VerifiedPhaseClaim
}

func completeNetworkT8Script() []networkFakeStep {
	var script []networkFakeStep
	for _, kind := range networkKinds {
		script = append(script, presentScript(kind)...)
	}
	return script
}

func TestNetworkT8ReobservesAllExactResourcesWithoutMutation(t *testing.T) {
	client, fake, target, fixture := prepareNetworkT8(t, completeNetworkT8Script()...)
	evidence, err := client.verifyNetworkForT8(context.Background(), fixture.claim, fixture.envelope, target)
	if err != nil {
		t.Fatalf("verifyNetworkForT8() = %v", err)
	}
	if !networkHexPattern.MatchString(evidence.stateRevision) || len(evidence.resources) != 6 ||
		evidence.observedAt != client.clock() || !evidence.validUntil.Equal(target.Preflight.ValidUntil()) {
		t.Fatalf("T8 network evidence = %#v", evidence)
	}
	for _, resource := range evidence.resources {
		if resource.Project != target.Configuration.Project() || (resource.IncarnationID == "" && resource.ParentIncarnationID == "") ||
			resource.DesiredStateFingerprint == "" {
			t.Fatalf("T8 network resource = %#v", resource)
		}
	}
	assertNoCreate(t, fake.calls)
}

func TestNetworkT8RejectsAbsenceAndDriftWithoutMutation(t *testing.T) {
	tests := []struct {
		name   string
		script []networkFakeStep
	}{
		{name: "absent network", script: []networkFakeStep{ok("[]")}},
		{name: "drifted network", script: []networkFakeStep{ok(strings.Replace(presentNetwork, `"autoCreateSubnetworks":false`, `"autoCreateSubnetworks":true`, 1))}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client, fake, target, fixture := prepareNetworkT8(t, test.script...)
			if _, err := client.verifyNetworkForT8(context.Background(), fixture.claim, fixture.envelope, target); err == nil {
				t.Fatal("network drift was accepted")
			}
			assertNoCreate(t, fake.calls)
		})
	}
}

func TestNetworkT8RejectsUnverifiedOrMismatchedEvidenceBeforeReads(t *testing.T) {
	client, fake, target, fixture := prepareNetworkT8(t)
	fixture.claim.Bytes = append([]byte(nil), fixture.claim.Bytes...)
	fixture.claim.Bytes[0] = '['
	if _, err := client.verifyNetworkForT8(context.Background(), fixture.claim, fixture.envelope, target); err == nil || len(fake.calls) != 0 {
		t.Fatalf("tampered claim error/calls = %v/%d", err, len(fake.calls))
	}

	client, fake, target, fixture = prepareNetworkT8(t)
	target.Preflight = networkPreflight(t, nil)
	if _, err := client.verifyNetworkForT8(context.Background(), fixture.claim, fixture.envelope, target); err == nil || len(fake.calls) != 0 {
		t.Fatalf("mismatched preflight error/calls = %v/%d", err, len(fake.calls))
	}
}
