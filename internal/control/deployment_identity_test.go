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

func TestDeploymentIdentitiesKeepOriginalChainAndRefuseReplay(t *testing.T) {
	for _, fault := range []string{"none", "tamper-address", "missing-address", "missing-host", "uncertain", "expired", "canceled"} {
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
			probe.inserts = 0
			probe.fault = fault
			switch fault {
			case "missing-address":
				address = DeploymentAddressEvidence{}
			case "expired":
				seedProbe.clock.Advance(time.Hour)
			case "canceled":
				cancel()
			}
			host, response, err := CreateDeploymentHostIdentity(ctx, options, parents, address)
			if (err == nil) != (fault == "none" || fault == "missing-host") {
				t.Fatal("host result", err)
			}
			if fault == "uncertain" {
				if probe.inserts != 1 || len(response) == 0 || len(host.JSON()) != 0 {
					t.Fatal("uncertain creation misreported")
				}
			}
			if err != nil {
				if fault != "uncertain" && probe.inserts != 0 {
					t.Fatal("unauthorized write")
				}
				return
			}
			if fault == "missing-host" {
				host = DeploymentIdentityEvidence{}
			}
			transfer, _, err := CreateDeploymentTransferIdentity(ctx, options, parents, host)
			if (err == nil) != (fault == "none") {
				t.Fatal("transfer result", err)
			}
			if fault == "missing-host" {
				if probe.inserts != 1 {
					t.Fatal("transfer without host")
				}
				return
			}
			if len(host.JSON()) == 0 || len(transfer.JSON()) == 0 || probe.inserts != 2 {
				t.Fatal("pair incomplete")
			}
			if _, _, err := CreateDeploymentHostIdentity(ctx, options, parents, address); err == nil || probe.inserts != 2 {
				t.Fatal("host replay")
			}
			if _, _, err := CreateDeploymentTransferIdentity(ctx, options, parents, host); err == nil || probe.inserts != 2 {
				t.Fatal("transfer replay")
			}
			if err := os.WriteFile(filepath.Join(directory.Path(), "deployment-host-identity-"+probe.operation+"-host-identity.verified.json"), []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
			if len(transfer.JSON()) != 0 {
				t.Fatal("changed predecessor accepted")
			}
		})
	}
}
