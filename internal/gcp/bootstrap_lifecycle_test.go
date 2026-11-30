// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/isolation"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

type lifecycleDelegate struct {
	observedSteps []string
	executedSteps []string
}

func (delegate *lifecycleDelegate) ObserveIntent(
	_ context.Context,
	stepID string,
	expected []control.ExpectedObservationV2,
) (string, time.Time, time.Time, []control.ExpectedObservationV2, error) {
	delegate.observedSteps = append(delegate.observedSteps, stepID)
	at := storageTestNow
	return hexRepeat("d"), at, at.Add(time.Minute), append([]control.ExpectedObservationV2(nil), expected...), nil
}

func (delegate *lifecycleDelegate) ExecuteClaimedStep(
	_ context.Context,
	claim control.VerifiedPhaseClaim,
) (control.ClaimedStepObservation, error) {
	delegate.executedSteps = append(delegate.executedSteps, claim.Record.StepID)
	return control.ClaimedStepObservation{}, nil
}

func (*lifecycleDelegate) ExecuteT8(
	context.Context,
	control.VerifiedPhaseClaim,
) (control.ClaimedStepObservation, isolation.T8Evidence, error) {
	return control.ClaimedStepObservation{}, isolation.T8Evidence{}, nil
}

func (*lifecycleDelegate) Document(context.Context, control.BootstrapEnvelopeV2, control.BootstrapLockHandleV2) error {
	return nil
}

func (*lifecycleDelegate) ProviderQuiescent(context.Context) (bool, error) { return true, nil }

func (*lifecycleDelegate) Finalize(
	context.Context,
	control.BootstrapEnvelopeV2,
	control.BootstrapLockHandleV2,
	control.RecordRefV1,
) error {
	return nil
}

func lifecyclePortFixture(
	t *testing.T,
	plan bootstrap.CompiledPlan,
	networkScript []networkFakeStep,
) (*BootstrapLifecyclePort, *ReadClient, *NetworkClient, *networkFake, *IAMClient, *iamSimulator, *lifecycleDelegate, *time.Time) {
	t.Helper()
	now := plan.Plan().CreatedAt.Add(2 * time.Minute)
	read, _ := testReadClient(t, "valid", 5*time.Second)
	read.clock = func() time.Time { return now }
	read.evidenceTTL = 5 * time.Minute
	network, networkFake := testNetworkClient(t, networkScript...)
	network.clock = func() time.Time { return now }
	iamSimulator := newIAMSimulator(t)
	iam := testIAMClient(t, iamSimulator)
	iam.clock = func() time.Time { return now }
	delegate := &lifecycleDelegate{}
	port, err := NewBootstrapLifecyclePort(BootstrapLifecyclePortOptions{
		Envelope: verifiedClaimEnvelope(t, plan), Configuration: validHarnessConfiguration(t),
		Read: read, Network: network, IAM: iam, Delegate: delegate, Clock: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewBootstrapLifecyclePort() = %v", err)
	}
	return port, read, network, networkFake, iam, iamSimulator, delegate, &now
}

func intentExpectedObservations(t *testing.T, envelope control.BootstrapEnvelopeV2, stepID string) []control.ExpectedObservationV2 {
	t.Helper()
	plan, err := bootstrap.ParseCompiledPlan(envelope.Plan)
	if err != nil {
		t.Fatal(err)
	}
	byID := make(map[string]control.ExpectedObservationV2, len(envelope.ExpectedObservations))
	for _, expected := range envelope.ExpectedObservations {
		byID[expected.ResourceID] = expected
	}
	for _, intent := range plan.Intents() {
		if intent.StepID != stepID {
			continue
		}
		result := make([]control.ExpectedObservationV2, len(intent.ResourceIDs))
		for index, id := range intent.ResourceIDs {
			result[index] = byID[id]
		}
		return result
	}
	t.Fatalf("missing intent %q", stepID)
	return nil
}

func TestBootstrapLifecycleConstructorRejectsConfigurationOutsideSealedPlan(t *testing.T) {
	plan := storageFixturePlan(t)
	read, _ := testReadClient(t, "valid", time.Second)
	network, _ := testNetworkClient(t)
	iam := testIAMClient(t, newIAMSimulator(t))

	_, err := NewBootstrapLifecyclePort(BootstrapLifecyclePortOptions{
		Envelope: verifiedClaimEnvelope(t, plan), Configuration: config.HarnessConfiguration{},
		Read: read, Network: network, IAM: iam, Delegate: &lifecycleDelegate{}, Clock: func() time.Time { return storageTestNow },
	})
	if !errors.Is(err, ErrBootstrapLifecycleRejected) {
		t.Fatalf("NewBootstrapLifecyclePort() error = %v", err)
	}
}

func TestBootstrapLifecycleObservesAndExecutesNetworkClaim(t *testing.T) {
	plan := storageFixturePlan(t)
	port, _, _, provider, _, _, delegate, _ := lifecyclePortFixture(t, plan, presentScript(bootstrap.IntentNetwork))
	expected := intentExpectedObservations(t, port.envelope, "t1-network")

	revision, observedAt, validUntil, observed, err := port.ObserveIntent(context.Background(), "t1-network", expected)
	if err != nil {
		t.Fatalf("ObserveIntent() = %v", err)
	}
	if revision == "" || !observedAt.Before(validUntil) || len(observed) != 1 || observed[0].ObservationClass != control.ObservationPartial {
		t.Fatalf("observed = %#v, revision=%q, interval=%s..%s", observed, revision, observedAt, validUntil)
	}
	preflight := port.observations["t1-network"].preflight
	claim := verifiedClaimForStep(t, plan, port.envelope, "t1-network", preflight, observed)
	result, err := port.ExecuteClaimedStep(context.Background(), claim)
	if err != nil {
		t.Fatalf("ExecuteClaimedStep() = %v", err)
	}
	if len(result.Resources) != 1 || result.Resources[0].Outcome != control.ResultDesired || result.Resources[0].ProviderDescriptorSHA256 == "" {
		t.Fatalf("result = %#v", result)
	}
	if len(provider.calls) == 0 || len(delegate.executedSteps) != 0 {
		t.Fatalf("provider calls = %d, delegate calls = %v", len(provider.calls), delegate.executedSteps)
	}
}

func TestBootstrapLifecycleExecutesIAMClaimAndConvertsResults(t *testing.T) {
	plan := storageFixturePlan(t)
	port, _, _, _, _, provider, delegate, _ := lifecyclePortFixture(t, plan, nil)
	expected := intentExpectedObservations(t, port.envelope, "t5-identities")
	_, _, _, observed, err := port.ObserveIntent(context.Background(), "t5-identities", expected)
	if err != nil {
		t.Fatalf("ObserveIntent() = %v", err)
	}
	preflight := port.observations["t5-identities"].preflight
	claim := verifiedClaimForStep(t, plan, port.envelope, "t5-identities", preflight, observed)
	result, err := port.ExecuteClaimedStep(context.Background(), claim)
	if err != nil {
		t.Fatalf("ExecuteClaimedStep() = %v", err)
	}
	if len(result.Resources) != len(expected) || len(provider.calls) == 0 || len(delegate.executedSteps) != 0 {
		t.Fatalf("result resources = %d, provider calls = %d, delegate calls = %v", len(result.Resources), len(provider.calls), delegate.executedSteps)
	}
	for _, resource := range result.Resources {
		if resource.Outcome != control.ResultCreated || resource.ProviderDescriptorSHA256 == "" {
			t.Fatalf("result resource = %#v", resource)
		}
	}
}

func TestBootstrapLifecycleRejectsStaleCachedObservationBeforeProvider(t *testing.T) {
	plan := storageFixturePlan(t)
	port, _, network, provider, _, _, _, now := lifecyclePortFixture(t, plan, presentScript(bootstrap.IntentNetwork))
	expected := intentExpectedObservations(t, port.envelope, "t1-network")
	_, _, _, observed, err := port.ObserveIntent(context.Background(), "t1-network", expected)
	if err != nil {
		t.Fatal(err)
	}
	preflight := port.observations["t1-network"].preflight
	claim := verifiedClaimForStep(t, plan, port.envelope, "t1-network", preflight, observed)
	*now = preflight.ValidUntil()
	network.clock = func() time.Time { return *now }

	if _, err := port.ExecuteClaimedStep(context.Background(), claim); !errors.Is(err, ErrBootstrapLifecycleRejected) {
		t.Fatalf("ExecuteClaimedStep() error = %v", err)
	}
	if len(provider.calls) != 0 {
		t.Fatalf("stale observation reached provider with %d calls", len(provider.calls))
	}
}

func TestBootstrapLifecycleEnforcesSealedAuthorizationDeadlineBeforeProvider(t *testing.T) {
	plan := storageFixturePlan(t)
	port, _, network, provider, _, _, _, now := lifecyclePortFixture(t, plan, presentScript(bootstrap.IntentNetwork))
	expected := intentExpectedObservations(t, port.envelope, "t1-network")
	_, _, _, observed, err := port.ObserveIntent(context.Background(), "t1-network", expected)
	if err != nil {
		t.Fatal(err)
	}
	preflight := port.observations["t1-network"].preflight
	claim := verifiedClaimForStep(t, plan, port.envelope, "t1-network", preflight, observed)
	*now = plan.Binding().ValidUntil
	network.clock = func() time.Time { return *now }

	if _, err := port.ExecuteClaimedStep(context.Background(), claim); !errors.Is(err, ErrNetworkRejected) {
		t.Fatalf("ExecuteClaimedStep() error = %v", err)
	}
	if len(provider.calls) != 0 {
		t.Fatalf("expired sealed authorization reached provider with %d calls", len(provider.calls))
	}
}

func TestBootstrapLifecycleDelegatesStepsOutsideT1ThroughT5(t *testing.T) {
	plan := storageFixturePlan(t)
	port, _, _, provider, _, iamProvider, delegate, _ := lifecyclePortFixture(t, plan, nil)
	expected := intentExpectedObservations(t, port.envelope, "t6-control-prefix")
	if _, _, _, _, err := port.ObserveIntent(context.Background(), "t6-control-prefix", expected); err != nil {
		t.Fatalf("ObserveIntent() = %v", err)
	}
	claim := control.VerifiedPhaseClaim{Record: control.BootstrapPhaseClaimV1{StepID: "t6-control-prefix"}}
	if _, err := port.ExecuteClaimedStep(context.Background(), claim); err != nil {
		t.Fatalf("ExecuteClaimedStep() = %v", err)
	}
	if len(delegate.observedSteps) != 1 || len(delegate.executedSteps) != 1 || len(provider.calls) != 0 || len(iamProvider.calls) != 0 {
		t.Fatalf("observed=%v executed=%v network=%d iam=%d", delegate.observedSteps, delegate.executedSteps, len(provider.calls), len(iamProvider.calls))
	}
}

func TestBootstrapLifecyclePreservesIAMCreationAcrossReplacement(t *testing.T) {
	plan := storageFixturePlan(t)
	port, _, _, _, client, provider, _, _ := lifecyclePortFixture(t, plan, nil)
	expected := intentExpectedObservations(t, port.envelope, "t5-identities")
	_, _, _, observed, err := port.ObserveIntent(context.Background(), "t5-identities", expected)
	if err != nil {
		t.Fatal(err)
	}
	claim := verifiedClaimForStep(t, plan, port.envelope, "t5-identities", port.observations["t5-identities"].preflight, observed)
	var originalID, email string
	setIAMRunner(t, client, iamInterceptRunner{inner: provider, after: func(request runner.Request, _ runner.Result) {
		if strings.HasPrefix(strings.Join(request.Arguments, " "), "iam service-accounts create ") && originalID == "" {
			email = request.Arguments[3] + "@" + testProject + ".iam.gserviceaccount.com"
			originalID = provider.accounts[email]
			provider.accounts[email] = "999999999999999999999"
		}
	}})
	result, err := port.ExecuteClaimedStep(context.Background(), claim)
	assertIAMFailure(t, "replacement", err, IAMFailureDrift)
	found := 0
	for _, resource := range result.Resources {
		if resource.Outcome != control.ResultUnknown {
			t.Fatal("failed operation promoted to success")
		}
		if resource.ServiceAccountCreation != nil {
			found++
			if resource.ServiceAccountCreation.UniqueID != originalID || originalID == "" {
				t.Fatal("lost original identity")
			}
		}
	}
	if found != 1 || provider.mutations != 1 || provider.accounts[email] != "999999999999999999999" {
		t.Fatal("lost evidence or mutated replacement")
	}
}
