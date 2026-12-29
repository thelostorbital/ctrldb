// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

type renewingSubnetInsert struct {
	*subnetStepProvider
	owner *DeploymentOwnership
	gap   bool
}

func (p *renewingSubnetInsert) PrepareSubnet(ctx context.Context, scope DeploymentOwnershipScope, r provision.NetworkCreationRequest, id string, evidence OwnershipEvidence, parent DeploymentNetworkCreationEvidence) ([]byte, time.Time, error) {
	raw, _, err := p.subnetStepProvider.PrepareSubnet(ctx, scope, r, id, evidence, parent)
	return raw, p.clock.Now().Add(4 * time.Minute), err
}

func (p *renewingSubnetInsert) InsertSubnet(ctx context.Context, r provision.NetworkCreationRequest, id string, preparation []byte) ([]byte, error) {
	if p.gap {
		// A provider reply can arrive before ownership is lost. The original
		// bytes must survive cancellation even though verification is forbidden.
		raw, err := p.subnetStepProvider.InsertSubnet(ctx, r, id, preparation)
		p.clock.Advance(150 * time.Second)
		return raw, err
	}
	// Model custody reads that outlast the initial ownership observation.
	// Renew from the real ownership actor, retaining the same acquisition.
	for range 3 {
		p.clock.Advance(50 * time.Second)
		if _, err := p.owner.Observe(ctx); err != nil {
			return nil, err
		}
	}
	return p.subnetStepProvider.InsertSubnet(ctx, r, id, preparation)
}

func TestDeploymentSubnetInsertTracksRenewedOwnership(t *testing.T) {
	for _, gap := range []bool{false, true} {
		name := "continuous"
		if gap {
			name = "ownership-gap"
		}
		t.Run(name, func(t *testing.T) {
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
			provider := &renewingSubnetInsert{&subnetStepProvider{clock: clock, directory: directory.path, operation: o.Record.OperationID, resource: "subnet", approvalUntil: *owner.original.Record.AuthorizationValidUntil}, owner, gap}
			request := provision.NetworkCreationRequest{ResourceID: "subnet", Collection: "subnetworks", Project: o.Record.Project, Region: "us-central1", DependsOn: []string{"network"}, IndirectResources: []string{"provider-created subnet routes"}, Body: json.RawMessage(`{"name":"example-subnet"}`)}
			step, err := newDeploymentSubnetStep(owner, parent, request, directory, provider, clock.Now)
			if err != nil {
				t.Fatal(err)
			}
			response, err := step.Execute(context.Background())
			if (err != nil) != gap || string(response) != `{"id":"5001"}` || provider.inserts != 1 {
				t.Fatalf("unexpected insertion outcome: gap=%v err=%v inserts=%d response=%q", gap, err, provider.inserts, response)
			}
			prefix := filepath.Join(directory.path, "deployment-subnet-"+o.Record.OperationID+"-subnet.")
			var result struct {
				TransportSucceeded bool
				Response           []byte
			}
			raw, readErr := os.ReadFile(prefix + "result.json")
			if readErr != nil || json.Unmarshal(raw, &result) != nil || !result.TransportSucceeded || string(result.Response) != string(response) {
				t.Fatal("original provider result lost after ownership supervision", readErr)
			}
			if gap {
				if provider.verifies != 0 {
					t.Fatal("ownership gap reached verification")
				}
				if _, err := os.Stat(prefix + "verified.json"); !os.IsNotExist(err) {
					t.Fatal("ownership gap marked verified")
				}
			} else if provider.verifies != 1 {
				t.Fatal("continuous ownership did not reach verification")
			}
			if _, err := step.Execute(context.Background()); err == nil || provider.inserts != 1 {
				t.Fatal("subnet insert was repeated")
			}
		})
	}
}
