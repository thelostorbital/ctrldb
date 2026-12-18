// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

func completedDeploymentNetworkFixture(t *testing.T, owner *DeploymentOwnership, clock *coordinatorClock, directory StateDirectory) *deploymentNetworkStep {
	t.Helper()
	clock.Advance(time.Second)
	p := &networkStepProvider{clock: clock, directory: directory.path, operation: owner.scope.OperationID, fault: "none"}
	r := provision.NetworkCreationRequest{ResourceID: "network", Collection: "networks", Project: owner.scope.Project, IndirectResources: []string{"provider-created default routes"}, Body: json.RawMessage(`{"name":"example-network"}`)}
	step, err := newDeploymentNetworkStep(owner, r, directory, p, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := step.Execute(context.Background()); err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Second)
	return step
}

func TestDeploymentNetworkHandoffRequiresSameOwnerAndOriginalJournal(t *testing.T) {
	for _, fault := range []string{"none", "missing parent", "incomplete parent", "different owner", "changed result", "replaced verified", "changed after admission", "changed during preparation", "changed after verification"} {
		t.Run(fault, func(t *testing.T) {
			o, _, clock := deploymentOptions(t)
			manager, err := acquireDeploymentOwnership(o)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { stopDeploymentManager(t, manager) })
			owner, err := bindDeploymentOwnership(context.Background(), manager, deploymentScope(o.Record), clock.Now)
			if err != nil {
				t.Fatal(err)
			}
			directory := fixtureStateDirectory(t)
			parent := completedDeploymentNetworkFixture(t, owner, clock, directory)
			evidence, err := parent.creationEvidence(owner)
			if err != nil {
				t.Fatal(err)
			}
			original := evidence.JSON()
			copy := evidence.JSON()
			copy[0] = '!'
			if !bytes.Equal(original, evidence.JSON()) {
				t.Fatal("caller altered parent custody")
			}
			if _, err := parent.creationEvidence(&DeploymentOwnership{}); err == nil {
				t.Fatal("foreign owner obtained parent custody")
			}
			p := &subnetStepProvider{clock: clock, directory: directory.path, operation: o.Record.OperationID, resource: "subnet", fault: "none", approvalUntil: *owner.original.Record.AuthorizationValidUntil}
			request := provision.NetworkCreationRequest{ResourceID: "subnet", Collection: "subnetworks", Project: o.Record.Project, Region: "us-central1", DependsOn: []string{"network"}, IndirectResources: []string{"provider-created subnet routes"}, Body: json.RawMessage(`{"name":"example-subnet"}`)}
			prefix := filepath.Join(directory.path, "deployment-network-"+o.Record.OperationID+"-network.")
			switch fault {
			case "missing parent":
				parent = nil
			case "incomplete parent":
				parent = &deploymentNetworkStep{owner: owner}
			case "different owner":
				parent.owner = &DeploymentOwnership{}
			case "changed result":
				if err := os.WriteFile(prefix+"result.json", []byte(`{"foreign":true}`), 0600); err != nil {
					t.Fatal(err)
				}
			case "replaced verified":
				raw, err := os.ReadFile(prefix + "verified.json")
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(prefix+"verified.json", prefix+"saved.json"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(prefix+"verified.json", raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			stepClock := clock.Now
			if fault == "changed during preparation" || fault == "changed after verification" {
				changed := false
				stepClock = func() time.Time {
					ready := p.prepares > 0
					if fault == "changed after verification" {
						_, err := os.Stat(filepath.Join(directory.path, "deployment-subnet-"+o.Record.OperationID+"-subnet.verified.json"))
						ready = err == nil
					}
					if ready && !changed {
						changed = true
						if err := os.WriteFile(prefix+"result.json", []byte(`{"foreign":true}`), 0600); err != nil {
							t.Fatal(err)
						}
					}
					return clock.Now()
				}
			}
			step, err := newDeploymentSubnetStep(owner, parent, request, directory, p, stepClock)
			if fault != "none" && fault != "changed after admission" && fault != "changed during preparation" && fault != "changed after verification" {
				if err == nil || p.prepares != 0 || p.inserts != 0 {
					t.Fatal("invalid parent reached subnet provider")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if fault == "changed after admission" {
				if err := os.WriteFile(prefix+"result.json", []byte(`{"foreign":true}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			_, err = step.Execute(context.Background())
			switch fault {
			case "changed after admission":
				if err == nil || p.prepares != 0 || p.inserts != 0 {
					t.Fatal("changed parent reached subnet provider")
				}
			case "changed during preparation":
				if err == nil || p.prepares != 1 || p.inserts != 0 {
					t.Fatal("changed parent dispatched subnet")
				}
			case "changed after verification":
				if err == nil || p.inserts != 1 {
					t.Fatal("late parent change marked completed")
				}
			default:
				if err != nil || p.inserts != 1 {
					t.Fatal("verified network did not connect to subnet", err)
				}
				raw, err := os.ReadFile(filepath.Join(directory.path, "deployment-subnet-"+o.Record.OperationID+"-subnet.intent.json"))
				var intent struct{ ParentCreation json.RawMessage }
				if err != nil || json.Unmarshal(raw, &intent) != nil || !bytes.Equal(intent.ParentCreation, original) {
					t.Fatal("subnet intent lost original network journal")
				}
			}
		})
	}
}
