// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// Use the real preparation and verification output from the process-boundary
// network test. Synthetic controller wrapping here tests parsing, not custody.
func assertDeploymentNetworkHandoff(t *testing.T, c *ReadClient, sdk string, plan provision.Plan, prepared plannedNetworkPreparation, response, proof []byte, sent, received time.Time) {
	t.Helper()
	at := c.clock().UTC()
	review, err := plan.Review(at)
	if err != nil {
		t.Fatal(err)
	}
	scope := control.DeploymentOwnershipScope{Account: review.Account, Project: review.Project, Environment: review.Environment, OperationID: "operation-example", PlanSHA256: review.DocumentSHA256, EnvelopeSHA256: strings.Repeat("a", 64)}
	requests, err := plan.NetworkRequests(at)
	if err != nil {
		t.Fatal(err)
	}
	encode := func(v any) []byte {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	intent := deploymentNetworkIntent{"DeploymentNetworkIntentV1", scope, requests[0], prepared.target.RequestID, sent, prepared.validUntil, json.RawMessage(`{"syntheticOwnership":true}`), prepared.JSON()}
	result := deploymentNetworkResult{"DeploymentNetworkResultV1", prepared.target.RequestID, bytes.Clone(response), true, received}
	attempt := deploymentNetworkVerificationAttempt{"DeploymentNetworkVerificationAttemptV1", prepared.target.RequestID, bytes.Clone(proof), true, at}
	verified := deploymentNetworkVerified{"DeploymentNetworkVerifiedV1", prepared.target.RequestID, bytes.Clone(proof), json.RawMessage(`{"syntheticOwnership":true}`)}
	journal := deploymentNetworkJournal{"DeploymentNetworkCreationEvidenceV1", scope, encode(intent), encode(result), encode(attempt), encode(verified)}
	original := encode(journal)
	parent, parsed, err := networkParentFromCreation(original, plan, scope, at)
	if err != nil || parent.networkID != "2001" || parsed.Route.IncarnationID != "7001" {
		t.Fatal("verified controller journal rejected", err)
	}
	// Prior observation expiry is not permission to skip a fresh preparation.
	if _, _, err := networkParentFromCreation(original, plan, scope, prepared.validUntil.Add(time.Second)); err != nil {
		t.Fatal("historical creation lost at observation expiry", err)
	}
	before := len(commandLog(t, sdk))
	for _, fault := range []string{"schema", "scope", "request", "uuid", "failed transport", "failed verification", "changed proof", "network", "route", "operation", "preparation", "future", "expiry", "unknown", "duplicate", "trailing"} {
		t.Run("handoff/"+fault, func(t *testing.T) {
			changed := journal
			in, res, att, ver := intent, result, attempt, verified
			var pr plannedNetworkVerification
			if json.Unmarshal(proof, &pr) != nil {
				t.Fatal("proof fixture")
			}
			switch fault {
			case "schema":
				changed.Schema = "OtherV1"
			case "scope":
				changed.Scope.OperationID = "other"
			case "request":
				in.Request.Body = json.RawMessage(`{}`)
			case "uuid":
				res.RequestID = "11111111-2222-4333-8444-555555555555"
			case "failed transport":
				res.TransportSucceeded = false
			case "failed verification":
				att.Succeeded = false
			case "changed proof":
				att.Evidence = []byte(`{}`)
			case "network":
				pr.NetworkID = "9999"
			case "route":
				pr.Route.ProviderID = "projects/foreign/global/routes/other"
			case "operation":
				pr.Operation = json.RawMessage(`{}`)
			case "preparation":
				in.Preparation = []byte(`{}`)
			case "future":
				att.ObservedAt = at.Add(time.Hour)
			case "expiry":
				in.AuthorizedUntil = sent
			}
			if fault == "network" || fault == "route" || fault == "operation" {
				ver.Proof = encode(pr)
				att.Evidence = encode(pr)
			}
			changed.Intent, changed.Result, changed.Verification, changed.Verified = encode(in), encode(res), encode(att), encode(ver)
			raw := encode(changed)
			switch fault {
			case "unknown":
				raw = append([]byte(`{"Unknown":true,`), raw[1:]...)
			case "duplicate":
				raw = append([]byte(`{"Schema":"DeploymentNetworkCreationEvidenceV1",`), raw[1:]...)
			case "trailing":
				raw = append(raw, '\n')
			}
			if _, _, err := networkParentFromCreation(raw, plan, scope, at); err == nil {
				t.Fatal("invalid network journal accepted")
			}
		})
	}
	if _, _, err := c.observeDeploymentSubnetPreparation(context.Background(), plan, scope, control.DeploymentNetworkCreationEvidence{}, "11111111-2222-4333-8444-555555555555", at.Add(time.Second)); err == nil {
		t.Fatal("empty sealed handoff accepted")
	}
	if len(commandLog(t, sdk)) != before {
		t.Fatal("invalid custody reached provider")
	}
}

func TestSubnetPreparationPreservesOriginalNetworkAndRoute(t *testing.T) {
	f := plannedSubnetComposition(t, false)
	target, prepared, err := f.client.observePlannedSubnetPreparation(context.Background(), f.plan, "subnet", f.parent, nil, f.target.RequestID, f.at.Add(20*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	var op networkSubmissionWire
	if json.Unmarshal(prepared.parentBefore.operation, &op) != nil {
		t.Fatal("operation fixture")
	}
	routes, err := parseAutomaticNetworkRoutes(prepared.baseline.routes, f.parent.target.Project, "projects/"+f.parent.target.Project+"/global/networks/"+f.parent.networkName, f.parent.dispatchedAt, op.EndTime)
	if err != nil || len(routes) != 1 {
		t.Fatal("route fixture", err)
	}
	original := plannedNetworkVerification{ProjectNumber: prepared.baseline.projectNumber, Network: prepared.parentBefore.network, Operation: prepared.parentBefore.operation, Route: routes[0]}
	if !subnetPreparationMatchesCreation(target, prepared, f.parent, original, f.at) {
		t.Fatal("unchanged original parent refused")
	}
	for _, fault := range []string{"project", "network", "operation", "route id", "route time", "route path", "expired"} {
		t.Run(fault, func(t *testing.T) {
			changed, at := original, f.at
			switch fault {
			case "project":
				changed.ProjectNumber = "9999"
			case "network":
				changed.Network = json.RawMessage(`{}`)
			case "operation":
				changed.Operation = json.RawMessage(`{}`)
			case "route id":
				changed.Route.IncarnationID = "9999"
			case "route time":
				changed.Route.CreationTime = changed.Route.CreationTime.Add(time.Second)
			case "route path":
				changed.Route.ProviderID = "projects/example-project/global/routes/foreign"
			case "expired":
				at = prepared.baseline.validUntil
			}
			if subnetPreparationMatchesCreation(target, prepared, f.parent, changed, at) {
				t.Fatal("replacement or stale preparation accepted")
			}
		})
	}
}
