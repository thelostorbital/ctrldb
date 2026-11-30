// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

func testPreflight(t *testing.T) observation.HarnessPreflight {
	t.Helper()
	// This fixture launches real helper processes but does not test timeout
	// behavior. Allow loaded developer/CI hosts time to start them; dedicated
	// process-boundary tests continue to exercise short production deadlines.
	client, _ := testReadClient(t, "valid", 30*time.Second)
	preflight, err := client.ObserveHarness(context.Background(), validHarnessReadRequest(t))
	if err != nil {
		t.Fatalf("ObserveHarness() error = %v", err)
	}
	return preflight
}

func testExpectedProbes(t *testing.T) []IAMProbe {
	t.Helper()
	configuration, principals := testPrincipals(t)
	probes, err := IAMExpectedProbes(principals, configuration, testPreflight(t), "t8-isolation-gate")
	if err != nil {
		t.Fatalf("IAMExpectedProbes() error = %v", err)
	}
	return probes
}

func oracleKey(principal, permission, resourceName string) string {
	return principal + " " + permission + " " + resourceName
}

func seedOracle(simulator *iamSimulator, probes []IAMProbe) {
	simulator.oracle = make(map[string]string, len(probes))
	for _, probe := range probes {
		access := "GRANTED"
		if probe.Expected == IAMDecisionNotGranted {
			access = "NOT_GRANTED"
		}
		simulator.oracle[oracleKey(probe.Principal, probe.Permission, probe.ResourceName)] = access
	}
}

func findProbe(probes []IAMProbe, principal, permission, nameSuffix string) (IAMProbe, bool) {
	for _, probe := range probes {
		if probe.Principal == principal && probe.Permission == permission && strings.HasSuffix(probe.ResourceName, nameSuffix) {
			return probe, true
		}
	}
	return IAMProbe{}, false
}

func testGateIntent() bootstrap.StepIntent {
	return bootstrap.StepIntent{StepID: "t8-isolation-gate", Kind: bootstrap.IntentIsolationGate, EnvelopeBindingSHA256: testBindingSHA, ExecutingIdentity: domain.IdentityHuman}
}

func testGateAuthorization(request IAMProofRequest) IAMMutationAuthorization {
	preflight := request.Preflight
	authorization := testAuthorization()
	authorization.StepID = "t8-isolation-gate"
	authorization.ObservationRevision = preflight.Revision()
	authorization.ObservedAt = preflight.ObservedAt()
	authorization.ValidUntil = preflight.ValidUntil()
	return authorization
}

func testProofRequest(t *testing.T) IAMProofRequest {
	t.Helper()
	configuration, principals := testPrincipals(t)
	return IAMProofRequest{
		Account: testHumanAccount, Project: testProject, TroubleshooterAPIEnabled: true,
		Principals: principals, Configuration: configuration, Preflight: testPreflight(t),
	}
}

func testBootstrapProofRequest(t *testing.T) BootstrapPermissionProofRequest {
	t.Helper()
	configuration, _ := testPrincipals(t)
	return BootstrapPermissionProofRequest{Account: testHumanAccount, Configuration: configuration, Preflight: testPreflightWithTroubleshooter(t, observation.APIEnabled)}
}

func testPreflightWithTroubleshooter(t *testing.T, state observation.APIState) observation.HarnessPreflight {
	t.Helper()
	source := testPreflight(t)
	apis := source.APIs()
	found := false
	for index := range apis {
		if apis[index].Name == IAMTroubleshooterAPI {
			apis[index].State = state
			found = true
		}
	}
	if !found {
		apis = append(apis, observation.APIService{Name: IAMTroubleshooterAPI, State: state})
	}
	result, err := observation.NewHarnessPreflight(observation.Seed{
		Account: source.Account(), Project: source.Project(), Region: source.Region(), Zone: source.Zone(),
		GcloudVersion: source.GcloudVersion(), CompletenessPolicy: source.CompletenessPolicy(),
		ObservedAt: source.ObservedAt(), ValidUntil: source.ValidUntil(), Schemas: source.Schemas(),
		Regions: source.Regions(), Zones: source.Zones(), MachineTypes: source.MachineTypes(),
		SubnetRanges: source.SubnetRanges(), Resources: source.Resources(), APIs: apis,
		Firewalls: source.Firewalls(), Exhaustive: source.Exhaustive(),
	})
	if err != nil {
		t.Fatalf("NewHarnessPreflight() error = %v", err)
	}
	return result
}

func bootstrapProofProbes(t *testing.T, request BootstrapPermissionProofRequest) []IAMProbe {
	t.Helper()
	grants, err := bootstrap.ExpectedPermissionGrants(request.Configuration, request.Account)
	if err != nil {
		t.Fatalf("ExpectedPermissionGrants() error = %v", err)
	}
	probes := make([]IAMProbe, len(grants))
	for index, grant := range grants {
		probes[index] = IAMProbe{
			StepID: grant.StepID, Principal: grant.Principal, Permission: grant.Permission,
			FullResourceName: grant.FullResourceName, ResourceName: grant.ResourceName,
			ResourceType: grant.ResourceType, ResourceService: grant.ResourceService,
			Expected: IAMDecisionGranted,
		}
	}
	return probes
}

func TestIAMExpectedProbesCoverEveryAllowAndDenyExactlyOnce(t *testing.T) {
	_, principals := testPrincipals(t)
	probes := testExpectedProbes(t)
	seen := make(map[string]struct{}, len(probes))
	for index, probe := range probes {
		key := iamProbeKey(probe)
		if _, duplicate := seen[key]; duplicate {
			t.Fatalf("duplicate probe %#v", probe)
		}
		seen[key] = struct{}{}
		if index > 0 && iamProbeKey(probes[index-1]) > key {
			t.Fatal("probes are not in canonical order")
		}
	}
	operator, destructive, wipe, vm, human := principals.TestOperator.Email, principals.TestDestructive.Email, principals.TestWipe.Email, principals.TestVM.Email, principals.Human.Email
	expectations := []struct {
		principal, permission, suffix string
		expected                      IAMDecision
	}{
		{operator, "compute.instances.create", "/instances/ctrldb-test-probe", IAMDecisionGranted},
		{operator, "compute.instances.create", "projects/example-project", IAMDecisionNotGranted},
		{operator, "compute.instances.delete", "/instances/ctrldb-test-probe", IAMDecisionNotGranted},
		{operator, "compute.instances.list", "projects/example-project", IAMDecisionGranted},
		{operator, "compute.firewalls.create", "/firewalls/public-mongodb", IAMDecisionNotGranted},
		{operator, "compute.firewalls.create", "/firewalls/ctrldb-test-iap-ssh", IAMDecisionNotGranted},
		{operator, "compute.networks.updatePolicy", "projects/example-project", IAMDecisionGranted},
		{operator, "compute.subnetworks.use", "/subnetworks/ctrldb-test-subnet", IAMDecisionGranted},
		{operator, "compute.zoneOperations.get", "projects/example-project", IAMDecisionGranted},
		{destructive, "compute.instances.delete", "/instances/ctrldb-test-probe", IAMDecisionGranted},
		{destructive, "compute.instances.delete", "projects/example-project", IAMDecisionNotGranted},
		{destructive, "compute.instances.create", "/instances/ctrldb-test-probe", IAMDecisionNotGranted},
		{destructive, "compute.networks.get", "projects/example-project", IAMDecisionNotGranted},
		{destructive, "compute.firewalls.delete", "/firewalls/ctrldb-test-internal", IAMDecisionNotGranted},
		{destructive, "compute.firewalls.delete", "/firewalls/public-mongodb", IAMDecisionNotGranted},
		{wipe, "compute.disks.delete", "/disks/ctrldb-test-probe", IAMDecisionGranted},
		{wipe, "compute.firewalls.delete", "/firewalls/ctrldb-test-iap-ssh", IAMDecisionNotGranted},
		{operator, "compute.snapshots.create", "/snapshots/ctrldb-test-probe", IAMDecisionNotGranted},
		{destructive, "compute.addresses.delete", "/addresses/ctrldb-test-probe", IAMDecisionNotGranted},
		{wipe, "compute.resourcePolicies.delete", "/resourcePolicies/ctrldb-test-probe", IAMDecisionNotGranted},
		{operator, "compute.networks.create", "/networks/ctrldb-test-probe", IAMDecisionNotGranted},
		{operator, "iam.serviceAccounts.create", "projects/example-project", IAMDecisionNotGranted},
		{destructive, "run.jobs.create", "projects/example-project", IAMDecisionNotGranted},
		{wipe, "cloudscheduler.jobs.delete", "/jobs/ctrldb-test-probe", IAMDecisionNotGranted},
		{operator, "iam.serviceAccounts.actAs", "/serviceAccounts/" + vm, IAMDecisionGranted},
		{operator, "iam.serviceAccounts.actAs", "/serviceAccounts/" + destructive, IAMDecisionNotGranted},
		{destructive, "iam.serviceAccounts.actAs", "/serviceAccounts/" + vm, IAMDecisionNotGranted},
		{human, "iam.serviceAccounts.getAccessToken", "/serviceAccounts/" + operator, IAMDecisionGranted},
		{human, "iam.serviceAccounts.getAccessToken", "/serviceAccounts/" + vm, IAMDecisionNotGranted},
	}
	for _, expectation := range expectations {
		probe, found := findProbe(probes, expectation.principal, expectation.permission, expectation.suffix)
		if !found || probe.Expected != expectation.expected || probe.StepID != "t8-isolation-gate" {
			t.Fatalf("expectation %+v: found=%t probe=%#v", expectation, found, probe)
		}
	}
	for _, probe := range probes {
		if probe.Principal == principals.CI.Email || probe.Principal == "" {
			t.Fatalf("workload identity probe emitted: %#v", probe)
		}
		if strings.Contains(probe.ResourceName, "foreign-project") || !strings.HasPrefix(probe.ResourceName, "projects/example-project") {
			t.Fatalf("probe outside the project: %#v", probe)
		}
	}
}

func TestIAMProbeValidationRejectsPrefixConfusionAndMismatchedFullName(t *testing.T) {
	probe := testExpectedProbes(t)[0]
	tests := []IAMProbe{probe, probe}
	tests[0].ResourceName = "projects/" + testProject + "-other"
	tests[0].FullResourceName = "//" + tests[0].ResourceService + "/" + tests[0].ResourceName
	tests[1].FullResourceName += "/other"
	for _, candidate := range tests {
		if err := iamValidateProbe(candidate, testProject); err == nil {
			t.Fatalf("iamValidateProbe(%#v) succeeded", candidate)
		}
	}
}

func TestProvePermissionsProducesValidatingMatrixWithExactArgv(t *testing.T) {
	probes := testExpectedProbes(t)
	simulator := newIAMSimulator(t)
	seedOracle(simulator, probes)
	client := testIAMClient(t, simulator)
	request := testProofRequest(t)
	matrix, err := client.ProvePermissions(context.Background(), testGateAuthorization(request), testGateIntent(), request)
	if err != nil {
		t.Fatalf("ProvePermissions() error = %v", err)
	}
	if len(simulator.calls) != len(probes) || len(matrix.Rows) != len(probes) {
		t.Fatalf("calls = %d rows = %d probes = %d", len(simulator.calls), len(matrix.Rows), len(probes))
	}
	if !matrix.ValidUntil.Equal(request.Preflight.ValidUntil()) {
		t.Fatalf("matrix validUntil = %s; want claim/preflight deadline %s", matrix.ValidUntil, request.Preflight.ValidUntil())
	}
	first := matrix.Rows[0].IAMProbe
	// The Troubleshooter request is recorded as its exact access tuple and
	// condition context; the production transport itself refuses any field
	// mask other than the contextual decision projection.
	want := "policy-intelligence troubleshoot-policy iam " + first.FullResourceName + " --principal-email=" + first.Principal + " --permission=" + first.Permission +
		" --resource-name=" + first.ResourceName + " --resource-type=" + first.ResourceType + " --resource-service=" + first.ResourceService +
		" --account=" + testHumanAccount + " --project=" + testProject + " --quiet --verbosity=error"
	if simulator.calls[0] != want {
		t.Fatalf("call[0] = %q\nwant      %q", simulator.calls[0], want)
	}
	if err := ValidateIAMPermissionMatrix(probes, matrix, testHumanAccount, testProject, fixedClock().Add(time.Second)); err != nil {
		t.Fatalf("ValidateIAMPermissionMatrix() error = %v", err)
	}
	reordered := append([]IAMProbe(nil), probes...)
	reordered[0], reordered[1] = reordered[1], reordered[0]
	if err := ValidateIAMPermissionMatrix(reordered, matrix, testHumanAccount, testProject, fixedClock().Add(time.Second)); err != nil {
		t.Fatalf("caller order must not matter: %v", err)
	}
	second, err := client.ProvePermissions(context.Background(), testGateAuthorization(request), testGateIntent(), request)
	if err != nil || second.Revision != matrix.Revision {
		t.Fatalf("second proof = %v revision %s != %s", err, second.Revision, matrix.Revision)
	}
	t5Authorization := testGateAuthorization(request)
	t5Authorization.StepID = "t5-identities"
	if _, err := client.ProvePermissions(context.Background(), t5Authorization, testIdentityIntent(), request); err != nil {
		t.Fatalf("T5 authorization must be accepted: %v", err)
	}
}

func TestProveBootstrapPermissionsProducesExactCompilerOwnedEvidence(t *testing.T) {
	request := testBootstrapProofRequest(t)
	probes := bootstrapProofProbes(t, request)
	simulator := newIAMSimulator(t)
	seedOracle(simulator, probes)
	client := testIAMClient(t, simulator)
	evidence, err := client.ProveBootstrapPermissions(context.Background(), request)
	if err != nil {
		t.Fatalf("ProveBootstrapPermissions() error = %v", err)
	}
	expected, _ := bootstrap.ExpectedPermissionGrants(request.Configuration, request.Account)
	if len(simulator.calls) != len(expected) || len(evidence.Grants) != len(expected) ||
		evidence.Account != request.Account || evidence.Project != request.Configuration.Project() ||
		evidence.Schema != bootstrap.PermissionEvidenceSchemaV2 || evidence.ObservedAt != fixedClock() ||
		evidence.ValidUntil != request.Preflight.ValidUntil() {
		t.Fatalf("bootstrap evidence/calls mismatch: calls=%d evidence=%#v", len(simulator.calls), evidence)
	}
	for index := range expected {
		if evidence.Grants[index] != expected[index] {
			t.Fatalf("grant[%d] = %#v, want %#v", index, evidence.Grants[index], expected[index])
		}
	}
	copy := evidence
	copy.Revision = ""
	encoded, _ := json.Marshal(copy)
	digest := sha256.Sum256(encoded)
	if evidence.Revision != hex.EncodeToString(digest[:]) {
		t.Fatalf("revision = %q", evidence.Revision)
	}
	first := probes[0]
	want := "policy-intelligence troubleshoot-policy iam " + first.FullResourceName + " --principal-email=" + first.Principal + " --permission=" + first.Permission +
		" --resource-name=" + first.ResourceName + " --resource-type=" + first.ResourceType + " --resource-service=" + first.ResourceService +
		" --account=" + testHumanAccount + " --project=" + testProject + " --quiet --verbosity=error"
	if simulator.calls[0] != want || simulator.mutations != 0 {
		t.Fatalf("first call/mutations = %q/%d", simulator.calls[0], simulator.mutations)
	}
}

func TestProveBootstrapPermissionsFailsClosed(t *testing.T) {
	request := testBootstrapProofRequest(t)
	probes := bootstrapProofProbes(t, request)
	for _, test := range []struct {
		name   string
		access string
		fail   bool
	}{
		{name: "denied", access: "NOT_GRANTED"},
		{name: "unknown", access: "UNKNOWN_CONDITIONAL"},
		{name: "command failure", fail: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			simulator := newIAMSimulator(t)
			seedOracle(simulator, probes)
			key := oracleKey(probes[0].Principal, probes[0].Permission, probes[0].ResourceName)
			if test.access != "" {
				simulator.oracle[key] = test.access
			}
			if test.fail {
				simulator.failCommand = "policy-intelligence troubleshoot-policy iam"
			}
			_, err := testIAMClient(t, simulator).ProveBootstrapPermissions(context.Background(), request)
			if err == nil || simulator.mutations != 0 {
				t.Fatalf("error/mutations = %v/%d", err, simulator.mutations)
			}
			if test.fail {
				var failure *IAMError
				if !errors.As(err, &failure) || failure.Kind() != IAMFailureProcess ||
					!strings.Contains(err.Error(), "permission probe "+probes[0].StepID+" "+probes[0].Permission) ||
					strings.Contains(err.Error(), request.Account) {
					t.Fatalf("missing safe typed probe diagnostic: %v", err)
				}
			}
		})
	}
	client := testIAMClient(t, newIAMSimulator(t))
	invalid := request
	invalid.Account = "other@example.invalid"
	if _, err := client.ProveBootstrapPermissions(context.Background(), invalid); err == nil || len(iamRunnerFor(t, client).(*iamSimulator).calls) != 0 {
		t.Fatalf("cross-context proof was not rejected before commands: %v", err)
	}
	disabled := request
	disabled.Preflight = testPreflightWithTroubleshooter(t, observation.APIDisabled)
	if _, err := client.ProveBootstrapPermissions(context.Background(), disabled); err == nil || len(iamRunnerFor(t, client).(*iamSimulator).calls) != 0 {
		t.Fatalf("disabled API proof was not rejected before commands: %v", err)
	}
}

func TestProveBootstrapPermissionsRejectsClockExpiryAndRegression(t *testing.T) {
	request := testBootstrapProofRequest(t)
	probes := bootstrapProofProbes(t, request)
	for _, times := range [][]time.Time{
		{fixedClock(), request.Preflight.ValidUntil()},
		{fixedClock(), fixedClock().Add(-time.Second)},
	} {
		simulator := newIAMSimulator(t)
		seedOracle(simulator, probes)
		client := testIAMClient(t, simulator)
		index := 0
		client.clock = func() time.Time {
			if index >= len(times) {
				return times[len(times)-1]
			}
			value := times[index]
			index++
			return value
		}
		if _, err := client.ProveBootstrapPermissions(context.Background(), request); err == nil || simulator.mutations != 0 {
			t.Fatalf("times %v: error/mutations = %v/%d", times, err, simulator.mutations)
		}
	}
}

func TestValidateIAMPermissionMatrixRefusesEveryDefect(t *testing.T) {
	probes := testExpectedProbes(t)
	simulator := newIAMSimulator(t)
	seedOracle(simulator, probes)
	client := testIAMClient(t, simulator)
	request := testProofRequest(t)
	matrix, err := client.ProvePermissions(context.Background(), testGateAuthorization(request), testGateIntent(), request)
	if err != nil {
		t.Fatalf("ProvePermissions() error = %v", err)
	}
	now := fixedClock().Add(time.Second)
	reseal := func(value *IAMPermissionMatrix) {
		revision, err := iamMatrixRevision(*value)
		if err != nil {
			t.Fatalf("revision: %v", err)
		}
		value.Revision = revision
	}
	cases := map[string]func(*IAMPermissionMatrix){
		"tampered revision": func(m *IAMPermissionMatrix) { m.Revision = testPlanSHA },
		"stale":             func(m *IAMPermissionMatrix) { m.ValidUntil = now; reseal(m) },
		"future": func(m *IAMPermissionMatrix) {
			m.ObservedAt = now.Add(time.Second)
			m.ValidUntil = now.Add(time.Minute)
			reseal(m)
		},
		"long lifetime":    func(m *IAMPermissionMatrix) { m.ValidUntil = m.ObservedAt.Add(time.Hour); reseal(m) },
		"cross-project":    func(m *IAMPermissionMatrix) { m.Project = "foreign-project"; reseal(m) },
		"cross-account":    func(m *IAMPermissionMatrix) { m.Account = "other@example.invalid"; reseal(m) },
		"schema":           func(m *IAMPermissionMatrix) { m.Schema = "other"; reseal(m) },
		"missing row":      func(m *IAMPermissionMatrix) { m.Rows = m.Rows[1:]; reseal(m) },
		"extra row":        func(m *IAMPermissionMatrix) { m.Rows = append(m.Rows, m.Rows[0]); reseal(m) },
		"duplicate row":    func(m *IAMPermissionMatrix) { m.Rows[1] = m.Rows[0]; reseal(m) },
		"reordered rows":   func(m *IAMPermissionMatrix) { m.Rows[0], m.Rows[1] = m.Rows[1], m.Rows[0]; reseal(m) },
		"cross-principal":  func(m *IAMPermissionMatrix) { m.Rows[0].Principal = "intruder@example.invalid"; reseal(m) },
		"wrong decision":   func(m *IAMPermissionMatrix) { m.Rows[0].Decision = iamOpposite(m.Rows[0].Decision); reseal(m) },
		"unknown decision": func(m *IAMPermissionMatrix) { m.Rows[0].Decision = IAMDecisionUnknownConditional; reseal(m) },
		"denied info":      func(m *IAMPermissionMatrix) { m.Rows[0].Decision = IAMDecisionUnknownInfoDenied; reseal(m) },
		"expectation drift": func(m *IAMPermissionMatrix) {
			m.Rows[0].Expected = iamOpposite(m.Rows[0].Expected)
			m.Rows[0].Decision = m.Rows[0].Expected
			reseal(m)
		},
	}
	for name, mutate := range cases {
		copyMatrix := matrix
		copyMatrix.Rows = append([]IAMPermissionDecision(nil), matrix.Rows...)
		mutate(&copyMatrix)
		err := ValidateIAMPermissionMatrix(probes, copyMatrix, testHumanAccount, testProject, now)
		assertIAMFailure(t, name, err, IAMFailureVerification)
	}
	if err := ValidateIAMPermissionMatrix(probes[:len(probes)-1], matrix, testHumanAccount, testProject, now); err == nil {
		t.Fatal("matrix with an unrequested row validated")
	}
}

func iamOpposite(decision IAMDecision) IAMDecision {
	if decision == IAMDecisionGranted {
		return IAMDecisionNotGranted
	}
	return IAMDecisionGranted
}

func TestProvePermissionsFailsClosedWithoutRunningCommands(t *testing.T) {
	probes := testExpectedProbes(t)
	valid := testProofRequest(t)
	cases := []struct {
		name   string
		mutate func(*IAMProofRequest, *IAMMutationAuthorization, *bootstrap.StepIntent)
		kind   IAMFailureKind
	}{
		{"api not observed enabled", func(r *IAMProofRequest, _ *IAMMutationAuthorization, _ *bootstrap.StepIntent) {
			r.TroubleshooterAPIEnabled = false
		}, IAMFailureInvalid},
		{"network intent", func(_ *IAMProofRequest, a *IAMMutationAuthorization, i *bootstrap.StepIntent) {
			i.Kind = bootstrap.IntentNetwork
			i.StepID = "t1-network"
			a.StepID = "t1-network"
		}, IAMFailureAuthorization},
		{"stale authorization", func(_ *IAMProofRequest, a *IAMMutationAuthorization, _ *bootstrap.StepIntent) { a.Now = a.ValidUntil }, IAMFailureAuthorization},
		{"wrong identity", func(_ *IAMProofRequest, a *IAMMutationAuthorization, i *bootstrap.StepIntent) {
			a.ExecutingIdentity = domain.IdentityTestOperator
			i.ExecutingIdentity = domain.IdentityTestOperator
		}, IAMFailureAuthorization},
		{"missing configuration", func(r *IAMProofRequest, _ *IAMMutationAuthorization, _ *bootstrap.StepIntent) {
			r.Configuration = config.HarnessConfiguration{}
		}, IAMFailureAuthorization},
		{"missing preflight", func(r *IAMProofRequest, _ *IAMMutationAuthorization, _ *bootstrap.StepIntent) {
			r.Preflight = observation.HarnessPreflight{}
		}, IAMFailureAuthorization},
		{"observation revision mismatch", func(_ *IAMProofRequest, a *IAMMutationAuthorization, _ *bootstrap.StepIntent) {
			a.ObservationRevision = strings.Repeat("f", 64)
		}, IAMFailureAuthorization},
		{"observation window mismatch", func(_ *IAMProofRequest, a *IAMMutationAuthorization, _ *bootstrap.StepIntent) {
			a.ValidUntil = a.ValidUntil.Add(time.Second)
		}, IAMFailureAuthorization},
		{"foreign principal set", func(r *IAMProofRequest, _ *IAMMutationAuthorization, _ *bootstrap.StepIntent) {
			r.Principals.Project = "foreign-project"
		}, IAMFailureInvalid},
		{"malformed account", func(r *IAMProofRequest, _ *IAMMutationAuthorization, _ *bootstrap.StepIntent) {
			r.Account = "Operator@Example.invalid"
		}, IAMFailureInvalid},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			simulator := newIAMSimulator(t)
			seedOracle(simulator, probes)
			client := testIAMClient(t, simulator)
			request, authorization, intent := valid, testGateAuthorization(valid), testGateIntent()
			testCase.mutate(&request, &authorization, &intent)
			_, err := client.ProvePermissions(context.Background(), authorization, intent, request)
			assertIAMFailure(t, testCase.name, err, testCase.kind)
			if len(simulator.calls) != 0 {
				t.Fatalf("%s ran %d commands", testCase.name, len(simulator.calls))
			}
		})
	}
	t.Run("authorization expiry between probes", func(t *testing.T) {
		simulator := newIAMSimulator(t)
		seedOracle(simulator, probes)
		client := testIAMClient(t, simulator)
		authorization := testGateAuthorization(valid)
		client.clock = func() time.Time {
			if len(simulator.calls) > 0 {
				return authorization.ValidUntil
			}
			return fixedClock()
		}
		_, err := client.ProvePermissions(context.Background(), authorization, testGateIntent(), valid)
		assertIAMFailure(t, "authorization expiry between probes", err, IAMFailureAuthorization)
		if len(simulator.calls) != 1 {
			t.Fatalf("commands after expiry = %d, want one completed probe", len(simulator.calls))
		}
	})
	t.Run("evaluation errors and unknown states are never a decision", func(t *testing.T) {
		simulator := newIAMSimulator(t)
		seedOracle(simulator, probes)
		client := testIAMClient(t, simulator)
		simulator.oracle[oracleKey(probes[0].Principal, probes[0].Permission, probes[0].ResourceName)] = "UNKNOWN_INFO_DENIED"
		matrix, err := client.ProvePermissions(context.Background(), testGateAuthorization(valid), testGateIntent(), valid)
		assertIAMFailure(t, "unknown observed decision", err, IAMFailureVerification)
		if matrix.Rows[0].Decision != IAMDecisionUnknownInfoDenied {
			t.Fatalf("unknown state: %v %#v", err, matrix.Rows[0])
		}
		assertIAMFailure(t, "unknown row", ValidateIAMPermissionMatrix(probes, matrix, testHumanAccount, testProject, fixedClock().Add(time.Minute)), IAMFailureVerification)
		// The Troubleshooter transport validates the whole response against the
		// requested tuple before the decision is parsed, so evaluation errors and
		// unknown enums are refused there as a failed provider read.
		simulator.oracle[oracleKey(probes[0].Principal, probes[0].Permission, probes[0].ResourceName)] = "ERRORS"
		matrix, err = client.ProvePermissions(context.Background(), testGateAuthorization(valid), testGateIntent(), valid)
		assertIAMFailure(t, "evaluation errors", err, IAMFailureProcess)
		if len(matrix.Rows) != 0 {
			t.Fatal("evaluation errors produced a matrix")
		}
		simulator.oracle[oracleKey(probes[0].Principal, probes[0].Permission, probes[0].ResourceName)] = "GARBAGE"
		matrix, err = client.ProvePermissions(context.Background(), testGateAuthorization(valid), testGateIntent(), valid)
		assertIAMFailure(t, "unknown enum", err, IAMFailureProcess)
		if len(matrix.Rows) != 0 {
			t.Fatal("unknown enum produced a matrix")
		}
		simulator.failCommand = "policy-intelligence troubleshoot-policy iam"
		_, err = client.ProvePermissions(context.Background(), testGateAuthorization(valid), testGateIntent(), valid)
		assertIAMFailure(t, "process failure", err, IAMFailureProcess)
	})
}

func TestProveBootstrapStepPermissionsUsesOnlySealedIntentCatalogue(t *testing.T) {
	plan := storageFixturePlan(t)
	request := BootstrapPermissionProofRequest{Account: storageTestAccount, Configuration: validHarnessConfiguration(t), Preflight: verifiedClaimPreflight(t, fixedClock())}
	for _, step := range []string{"t1-network", "t5-identities", "terminal-lock-release"} {
		t.Run(step, func(t *testing.T) {
			simulator := newIAMSimulator(t)
			seedOracle(simulator, bootstrapProofProbes(t, request))
			client := testIAMClient(t, simulator)
			evidence, err := client.ProveBootstrapStepPermissions(context.Background(), request, plan, step)
			if err != nil {
				t.Fatal(err)
			}
			var expected []bootstrap.PermissionGrant
			for _, grant := range plan.PermissionEvidence().Grants {
				if grant.StepID == step {
					expected = append(expected, grant)
				}
			}
			if len(evidence.Grants) != len(expected) || len(simulator.calls) != len(expected) || simulator.mutations != 0 {
				t.Fatal("step permission scope differs")
			}
			for index, grant := range expected {
				if grant != evidence.Grants[index] {
					t.Fatal("step grant differs from approved plan")
				}
			}
			if !evidence.ObservedAt.Equal(fixedClock()) || !evidence.ValidUntil.Equal(request.Preflight.ValidUntil()) {
				t.Fatal("proof reused initial plan evidence window")
			}
		})
	}
	for _, step := range []string{"", "unknown-step", "t1-network"} {
		simulator := newIAMSimulator(t)
		client := testIAMClient(t, simulator)
		candidate := request
		if step == "t1-network" {
			candidate.Configuration = validHarnessConfiguration(t, "ctrldb-test-abcdef12-")
		}
		if _, err := client.ProveBootstrapStepPermissions(context.Background(), candidate, plan, step); err == nil || len(simulator.calls) != 0 {
			t.Fatal("unbound request reached provider")
		}
	}
}

func TestProveBootstrapInitialPermissionsNeverProbesAbsentChildren(t *testing.T) {
	request := testBootstrapProofRequest(t)
	simulator := newIAMSimulator(t)
	grants, _, err := bootstrap.InitialPermissionCatalogue(request.Configuration, request.Account)
	if err != nil {
		t.Fatal(err)
	}
	initial := make([]IAMProbe, 0, len(grants))
	for _, grant := range grants {
		initial = append(initial, IAMProbe{
			StepID: grant.StepID, Principal: grant.Principal, Permission: grant.Permission,
			FullResourceName: grant.FullResourceName, ResourceName: grant.ResourceName,
			ResourceType: grant.ResourceType, ResourceService: grant.ResourceService, Expected: IAMDecisionGranted,
		})
	}
	seedOracle(simulator, initial)
	client := testIAMClient(t, simulator)
	evidence, err := client.ProveBootstrapInitialPermissions(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	unique := make(map[IAMProbe]bool)
	for _, probe := range initial {
		probe.StepID = ""
		unique[probe] = true
	}
	if len(evidence.Grants) != len(initial) || len(evidence.Deferred) == 0 || len(simulator.calls) != len(unique) || simulator.mutations != 0 {
		t.Fatal("initial permission boundary differs")
	}
	if len(unique) >= len(initial) {
		t.Fatal("fixture does not exercise duplicate step tuples")
	}
	if err := bootstrap.ValidateInitialPermissionEvidence(request.Configuration, request.Account, evidence, fixedClock()); err != nil {
		t.Fatal(err)
	}
	for _, grant := range evidence.Grants {
		if grant.ResourceType != "cloudresourcemanager.googleapis.com/Project" || !grant.Granted {
			t.Fatal("child permission fabricated")
		}
	}
}
