// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

func iamContextFixture(t *testing.T, target sdkIAMContextTarget, overall, allow, deny, boundary string) string {
	t.Helper()
	var wire diskLabelIAMWire
	p := target.Probe
	wire.Context.Resource.Name, wire.Context.Resource.Service, wire.Context.Resource.Type = p.ResourceName, p.ResourceService, p.ResourceType
	wire.Decision.Tuple.Principal, wire.Decision.Tuple.Resource, wire.Decision.Tuple.Permission = p.Principal, p.FullResourceName, p.Permission
	wire.Decision.Overall, wire.Decision.Allow, wire.Decision.Deny, wire.Decision.Boundary = overall, allow, deny, boundary
	raw, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func testIAMContextTarget() sdkIAMContextTarget {
	return sdkIAMContextTarget{Account: "operator@example.invalid", Project: "example-project", Probe: IAMProbe{
		Principal: "operator@example.invalid", Permission: "compute.disks.list", FullResourceName: "//cloudresourcemanager.googleapis.com/projects/example-project",
		ResourceName: "projects/example-project", ResourceService: "cloudresourcemanager.googleapis.com", ResourceType: iamResourceTypeProject,
	}}
}

func TestIAMContextExactTupleAndBoundary(t *testing.T) {
	target := testIAMContextTarget()
	raw := iamContextFixture(t, target, "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED")
	if got, err := parseIAMContext([]byte(raw), target); err != nil || got != IAMDecisionGranted {
		t.Fatal(got, err)
	}
	for _, bad := range []string{
		strings.Replace(raw, "operator@example.invalid", "foreign@example.invalid", 1),
		strings.Replace(raw, "compute.disks.list", "compute.disks.delete", 1),
		strings.Replace(raw, `"fullResourceName":"//cloudresourcemanager.googleapis.com/projects/example-project"`, `"fullResourceName":"//cloudresourcemanager.googleapis.com/projects/foreign-project"`, 1),
		strings.Replace(raw, `"name":"projects/example-project"`, `"name":"projects/foreign-project"`, 1),
		strings.Replace(raw, `"type":"cloudresourcemanager.googleapis.com/Project"`, `"type":"compute.googleapis.com/Disk"`, 1),
		strings.Replace(raw, `"boundary":"PAB_ACCESS_STATE_ALLOWED"`, `"boundary":"PAB_ACCESS_STATE_UNKNOWN_INFO"`, 1),
		strings.Replace(raw, `"boundary":"PAB_ACCESS_STATE_ALLOWED"`, `"boundary":"PAB_ACCESS_STATE_NOT_ALLOWED"`, 1),
		strings.Replace(raw, `,"boundary":"PAB_ACCESS_STATE_ALLOWED"`, "", 1),
		strings.Replace(raw, `"conditionContext":`, `"ConditionContext":`, 1),
		strings.Replace(raw, `"permission":`, `"permission":"compute.disks.delete","permission":`, 1),
		raw + `{}`,
	} {
		if _, err := parseIAMContext([]byte(bad), target); err == nil {
			t.Fatal("unsafe response admitted", bad)
		}
	}
	for _, tc := range []struct {
		overall, allow, deny, boundary string
		want                           IAMDecision
	}{
		{"CAN_ACCESS", "GRANTED", "NOT_DENIED", "NOT_ENFORCED", IAMDecisionGranted},
		{"CANNOT_ACCESS", "GRANTED", "NOT_DENIED", "NOT_ALLOWED", IAMDecisionNotGranted},
		{"CANNOT_ACCESS", "NOT_GRANTED", "NOT_DENIED", "ALLOWED", IAMDecisionNotGranted},
		{"CANNOT_ACCESS", "GRANTED", "DENIED", "ALLOWED", IAMDecisionNotGranted},
		{"UNKNOWN_INFO", "GRANTED", "NOT_DENIED", "UNKNOWN_INFO", IAMDecisionUnknownInfoDenied},
		{"UNKNOWN_CONDITIONAL", "UNKNOWN_CONDITIONAL", "NOT_DENIED", "ALLOWED", IAMDecisionUnknownConditional},
	} {
		got, err := parseIAMContext([]byte(iamContextFixture(t, target, tc.overall, "ALLOW_ACCESS_STATE_"+tc.allow, "DENY_ACCESS_STATE_"+tc.deny, "PAB_ACCESS_STATE_"+tc.boundary)), target)
		if err != nil || got != tc.want {
			t.Fatal(tc, got, err)
		}
	}
}

type iamBoundaryFaultRunner struct {
	inner runner.Runner
	fault string
}

func (r iamBoundaryFaultRunner) Run(ctx context.Context, request runner.Request) (runner.Result, error) {
	result, err := r.inner.Run(ctx, request)
	if err != nil || len(request.Arguments) < 3 || strings.Join(request.Arguments[:3], " ") != "policy-intelligence troubleshoot-policy iam" {
		return result, err
	}
	var wire diskLabelIAMWire
	if err := json.Unmarshal(result.Stdout, &wire); err != nil {
		return result, err
	}
	switch r.fault {
	case "denied":
		wire.Decision.Overall, wire.Decision.Boundary = "CANNOT_ACCESS", "PAB_ACCESS_STATE_NOT_ALLOWED"
	case "unknown":
		wire.Decision.Overall, wire.Decision.Boundary = "UNKNOWN_INFO", "PAB_ACCESS_STATE_UNKNOWN_INFO"
	case "missing":
		wire.Decision.Boundary = ""
	case "principal":
		wire.Decision.Tuple.Principal = "foreign@example.invalid"
	case "context":
		wire.Context.Resource.Name = "projects/foreign-project"
	}
	result.Stdout, err = json.Marshal(wire)
	return result, err
}

func TestBootstrapIAMBoundaryFaultsCannotProduceProof(t *testing.T) {
	for _, fault := range []string{"denied", "unknown", "missing", "principal", "context"} {
		t.Run(fault, func(t *testing.T) {
			request := testBootstrapProofRequest(t)
			simulator := newIAMSimulator(t)
			seedOracle(simulator, bootstrapProofProbes(t, request))
			client := testIAMClient(t, simulator)
			setIAMRunner(t, client, iamBoundaryFaultRunner{simulator, fault})
			if _, err := client.ProveBootstrapPermissions(context.Background(), request); err == nil {
				t.Fatal("unsafe proof emitted")
			}
			if simulator.mutations != 0 {
				t.Fatal("permission failure mutated provider")
			}
		})
	}
}

type iamContextTimeoutRunner struct{}

func (iamContextTimeoutRunner) Run(context.Context, runner.Request) (runner.Result, error) {
	return runner.Result{Stdout: []byte("SYNTHETIC_SECRET")}, &processFailure{kind: processFailureTimeout}
}
