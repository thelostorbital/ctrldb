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

type privateNetworkProbe struct {
	*networkStepProvider
	*subnetStepProvider
	restoreFault string
}

func (p *privateNetworkProbe) PrepareSubnet(ctx context.Context, scope DeploymentOwnershipScope, r provision.NetworkCreationRequest, id string, e OwnershipEvidence, parent DeploymentNetworkCreationEvidence) ([]byte, time.Time, error) {
	p.resource = r.ResourceID
	if r.ResourceID == "restore-subnet" {
		p.subnetStepProvider.fault = p.restoreFault
		if p.restoreFault == "primary-tamper" {
			path := filepath.Join(p.subnetStepProvider.directory, "deployment-subnet-"+scope.OperationID+"-subnet.verified.json")
			if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
				return nil, time.Time{}, err
			}
		}
	}
	return p.subnetStepProvider.PrepareSubnet(ctx, scope, r, id, e, parent)
}

func TestDeploymentPrivateNetworkKeepsOriginalParentAndStopsOnFailure(t *testing.T) {
	for _, fault := range []string{"none", "network-denied", "subnet-denied", "subnet-uncertain", "restore-denied", "restore-uncertain", "primary-tamper", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			seed, seedProbe, owner, _ := policySeedFixture(t, "")
			directory := fixtureStateDirectory(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			network := &networkStepProvider{clock: seedProbe.clock, directory: directory.Path(), operation: seed.approval.Scope().OperationID, cancel: cancel}
			subnet := &subnetStepProvider{clock: seedProbe.clock, directory: directory.Path(), operation: seed.approval.Scope().OperationID, resource: "subnet", cancel: cancel}
			switch fault {
			case "network-denied":
				network.fault = "denied"
			case "subnet-denied":
				subnet.fault = "denied"
			case "subnet-uncertain":
				subnet.fault = "transport"
			case "canceled":
				cancel()
			}
			restoreFault := ""
			switch fault {
			case "restore-denied":
				restoreFault = "denied"
			case "restore-uncertain":
				restoreFault = "transport"
			case "primary-tamper":
				restoreFault = fault
			}
			options := DeploymentPrivateNetworkOptions{Owner: owner, Approval: seed.approval, Provider: &privateNetworkProbe{network, subnet, restoreFault}, Directory: directory, Clock: seedProbe.clock.Now}
			result, response, err := CreateDeploymentPrivateNetwork(ctx, options)
			if (err == nil) != (fault == "none") {
				t.Fatal("completion", err)
			}
			wantNetwork, wantSubnet := 1, 2
			switch fault {
			case "network-denied", "canceled":
				wantNetwork, wantSubnet = 0, 0
			case "subnet-denied":
				wantSubnet = 0
			case "subnet-uncertain", "restore-denied", "primary-tamper":
				wantSubnet = 1
			}
			if network.inserts != wantNetwork || subnet.inserts != wantSubnet {
				t.Fatal("dependency dispatched after failure", network.inserts, subnet.inserts)
			}
			if (fault == "subnet-uncertain" || fault == "restore-uncertain") && string(response) != `{"id":"5001"}` {
				t.Fatal("uncertain original response lost")
			}
			if fault == "none" {
				raw := result.JSON()
				if !bytes.Contains(raw, []byte("DeploymentNetworkCreationEvidenceV1")) || !bytes.Contains(raw, []byte("DeploymentSubnetVerifiedV1")) || !bytes.Contains(raw, []byte("restore-subnet")) {
					t.Fatal("original parent and child records missing")
				}
				raw[0] = '!'
				if result.JSON()[0] == '!' {
					t.Fatal("mutable evidence")
				}
				path := filepath.Join(directory.Path(), "deployment-network-"+seed.approval.Scope().OperationID+"-network.verified.json")
				if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
				if len(result.JSON()) != 0 {
					t.Fatal("changed parent journal still granted custody")
				}
			} else if len(result.JSON()) != 0 {
				t.Fatal("partial failure granted completion evidence")
			}
			if fault != "canceled" {
				if _, _, err := CreateDeploymentPrivateNetwork(context.Background(), options); err == nil || network.inserts != wantNetwork || subnet.inserts != wantSubnet {
					t.Fatal("original attempt replayed")
				}
			}
		})
	}
}

func TestDeploymentNetworkRequestCopyPreservesApprovedRepresentation(t *testing.T) {
	for _, dependencies := range [][]string{nil, {}, {"network"}} {
		original := provision.NetworkCreationRequest{ResourceID: "network", DependsOn: dependencies, IndirectResources: []string{"provider-created default routes"}, Body: json.RawMessage(`{"name":"example-network"}`)}
		copied := detachNetworkRequest(original)
		before, _ := json.Marshal(original)
		after, _ := json.Marshal(copied)
		if !bytes.Equal(before, after) {
			t.Fatal("copy changed approved JSON", string(before), string(after))
		}
		copied.Body[0] = '!'
		copied.IndirectResources[0] = "changed"
		if len(copied.DependsOn) > 0 {
			copied.DependsOn[0] = "changed"
		}
		unchanged, _ := json.Marshal(original)
		if !bytes.Equal(before, unchanged) {
			t.Fatal("copy aliases approved request")
		}
	}
}
