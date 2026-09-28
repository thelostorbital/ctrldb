// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDeploymentAdminFirewallRequiresOriginalPair(t *testing.T) {
	for _, fault := range []string{"none", "missing-transfer", "tamper-transfer", "uncertain", "expired", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			seed, seedProbe, owner, _ := policySeedFixture(t, "")
			directory := fixtureStateDirectory(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			network := &networkStepProvider{clock: seedProbe.clock, directory: directory.Path(), operation: seed.approval.Scope().OperationID, cancel: cancel}
			subnet := &subnetStepProvider{clock: seedProbe.clock, directory: directory.Path(), operation: seed.approval.Scope().OperationID, resource: "subnet", cancel: cancel}
			parents, _, err := CreateDeploymentPrivateNetwork(ctx, DeploymentPrivateNetworkOptions{Owner: owner, Approval: seed.approval, Provider: &privateNetworkProbe{network, subnet, ""}, Directory: directory, Clock: seedProbe.clock.Now})
			if err != nil {
				t.Fatal(err)
			}
			probe := &routerControllerProbe{clock: seedProbe.clock, directory: directory.Path(), operation: seed.approval.Scope().OperationID}
			options := DeploymentRouterOptions{Owner: owner, Approval: seed.approval, Provider: probe, Directory: directory, Clock: seedProbe.clock.Now}
			router, _, err := CreateDeploymentRouter(ctx, options, parents)
			if err != nil {
				t.Fatal(err)
			}
			address, _, err := CreateDeploymentAddress(ctx, options, parents, router)
			if err != nil {
				t.Fatal(err)
			}
			host, _, err := CreateDeploymentHostIdentity(ctx, options, parents, address)
			if err != nil {
				t.Fatal(err)
			}
			transfer, _, err := CreateDeploymentTransferIdentity(ctx, options, parents, host)
			if err != nil {
				t.Fatal(err)
			}
			probe.inserts = 0
			probe.fault = fault
			switch fault {
			case "missing-transfer":
				transfer = DeploymentIdentityEvidence{}
			case "expired":
				seedProbe.clock.Advance(time.Hour)
			case "canceled":
				cancel()
			}
			firewall, response, err := CreateDeploymentAdminFirewall(ctx, options, parents, transfer)
			if (err == nil) != (fault == "none") {
				t.Fatal("result", err)
			}
			expected := 0
			if fault == "none" || fault == "uncertain" {
				expected = 1
			}
			if probe.inserts != expected {
				t.Fatal("unauthorized write")
			}
			if fault == "uncertain" && len(response) == 0 {
				t.Fatal("lost original response")
			}
			if fault != "none" {
				if len(firewall.JSON()) != 0 {
					t.Fatal("failed step granted evidence")
				}
				return
			}
			if len(firewall.JSON()) == 0 {
				t.Fatal("missing original evidence")
			}
			if _, _, err := CreateDeploymentAdminFirewall(ctx, options, parents, transfer); err == nil || probe.inserts != 1 {
				t.Fatal("replay")
			}
			if err := os.WriteFile(filepath.Join(directory.Path(), "deployment-transfer-identity-"+probe.operation+"-transfer-identity.verified.json"), []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
			if len(firewall.JSON()) != 0 {
				t.Fatal("changed predecessor accepted")
			}
		})
	}
}
