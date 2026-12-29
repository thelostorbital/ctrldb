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

func TestDeploymentDiskPairRequiresOriginalFirewallAndBoot(t *testing.T) {
	for _, fault := range []string{"none", "missing-firewall", "tamper-firewall", "expired", "uncertain"} {
		t.Run(fault, func(t *testing.T) {
			seed, seedProbe, owner, _ := policySeedFixture(t, "", true)
			directory := fixtureStateDirectory(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			operation := seed.approval.Scope().OperationID
			network := &networkStepProvider{clock: seedProbe.clock, directory: directory.Path(), operation: operation, cancel: cancel}
			subnet := &subnetStepProvider{clock: seedProbe.clock, directory: directory.Path(), operation: operation, resource: "subnet", cancel: cancel}
			parents, _, err := CreateDeploymentPrivateNetwork(ctx, DeploymentPrivateNetworkOptions{Owner: owner, Approval: seed.approval, Provider: &privateNetworkProbe{network, subnet, ""}, Directory: directory, Clock: seedProbe.clock.Now})
			if err != nil {
				t.Fatal(err)
			}
			options := DeploymentRouterOptions{Owner: owner, Approval: seed.approval, Provider: &routerControllerProbe{clock: seedProbe.clock, directory: directory.Path(), operation: operation}, Directory: directory, Clock: seedProbe.clock.Now}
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
			firewall, _, err := CreateDeploymentAdminFirewall(ctx, options, parents, transfer)
			if err != nil {
				t.Fatal(err)
			}
			provider := &diskStepProvider{clock: seedProbe.clock, directory: directory.Path(), operation: operation, cancel: cancel}
			disks := DeploymentDiskOptions{Owner: owner, Approval: seed.approval, Provider: provider, Directory: directory, Clock: seedProbe.clock.Now}
			if _, _, err := CreateDeploymentDataDisk(ctx, disks, DeploymentDiskEvidence{}); err == nil || provider.inserts != 0 {
				t.Fatal("missing boot accepted")
			}
			switch fault {
			case "missing-firewall":
				firewall = DeploymentAdminFirewallEvidence{}
			case "tamper-firewall":
				path := filepath.Join(directory.Path(), "deployment-admin-firewall-"+operation+"-admin-firewall.verified.json")
				if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			case "expired":
				seedProbe.clock.Advance(time.Hour)
			case "uncertain":
				provider.fault = "transport"
			}
			boot, response, err := CreateDeploymentBootDisk(ctx, disks, firewall)
			if (err == nil) != (fault == "none") {
				t.Fatal("boot result", err)
			}
			want := 0
			if fault == "none" || fault == "uncertain" {
				want = 1
			}
			if provider.inserts != want {
				t.Fatal("unauthorized boot insert")
			}
			if fault != "none" {
				if len(boot.JSON()) != 0 {
					t.Fatal("failed boot promoted")
				}
				if fault == "uncertain" && len(response) == 0 {
					t.Fatal("lost original response")
				}
				return
			}
			if len(boot.JSON()) == 0 {
				t.Fatal("missing boot evidence")
			}
			if _, _, err := CreateDeploymentBootDisk(ctx, disks, firewall); err == nil || provider.inserts != 1 {
				t.Fatal("boot replay")
			}
			data, _, err := CreateDeploymentDataDisk(ctx, disks, boot)
			if err != nil || len(data.JSON()) == 0 || provider.inserts != 2 {
				t.Fatal("data pair", err)
			}
			for _, vmFault := range []string{"none", "missing-data", "uncertain", "expired", "canceled"} {
				t.Run("instance-"+vmFault, func(t *testing.T) {
					vmDir := fixtureStateDirectory(t)
					vmCtx, stop := context.WithCancel(context.Background())
					defer stop()
					vmClock := seedProbe.clock.Now
					input := data
					if vmFault == "missing-data" {
						input = DeploymentDiskEvidence{}
					}
					if vmFault == "expired" {
						vmClock = func() time.Time { return seed.approval.ValidUntil() }
					}
					if vmFault == "canceled" {
						stop()
					}
					probe := &routerControllerProbe{clock: seedProbe.clock, directory: vmDir.Path(), operation: operation, fault: vmFault}
					opts := DeploymentRouterOptions{Owner: owner, Approval: seed.approval, Provider: probe, Directory: vmDir, Clock: vmClock}
					vm, response, err := CreateDeploymentInstance(vmCtx, opts, input)
					if (err == nil) != (vmFault == "none") || (len(vm.JSON()) > 0) != (vmFault == "none") {
						t.Fatal("VM outcome", err)
					}
					writes := 0
					if vmFault == "none" || vmFault == "uncertain" {
						writes = 1
					}
					if probe.inserts != writes {
						t.Fatal("unauthorized VM write")
					}
					if vmFault == "uncertain" && len(response) == 0 {
						t.Fatal("VM original response lost")
					}
					if vmFault == "none" {
						if _, _, err := CreateDeploymentInstance(vmCtx, opts, input); err == nil || probe.inserts != 1 {
							t.Fatal("VM replay")
						}
						expired := opts
						expired.Clock = func() time.Time { return seed.approval.ValidUntil() }
						if _, _, e := UploadDeploymentBootstrapExecutable(vmCtx, expired, vm); e == nil || probe.inserts != 1 {
							t.Fatal("expired bootstrap upload admission wrote")
						}
						if _, _, e := CreateDeploymentHostReadRole(vmCtx, opts, DeploymentHostAccessEvidence{}); e == nil || probe.inserts != 1 {
							t.Fatal("host role without the original upload wrote")
						}
						if _, _, e := GrantDeploymentHostReads(vmCtx, opts, DeploymentHostAccessEvidence{}); e == nil || probe.inserts != 1 {
							t.Fatal("host binding without original role wrote")
						}
						object, _, objectErr := UploadDeploymentBootstrapExecutable(vmCtx, opts, vm)
						if objectErr != nil || len(object.JSON()) == 0 || probe.inserts != 2 {
							t.Fatal("bootstrap upload", objectErr)
						}
						role, _, roleErr := CreateDeploymentHostReadRole(vmCtx, opts, object)
						if roleErr != nil || len(role.JSON()) == 0 {
							t.Fatal("host role", roleErr)
						}
						granted, _, grantErr := GrantDeploymentHostReads(vmCtx, opts, role)
						if grantErr != nil || len(granted.JSON()) == 0 || probe.inserts != 4 {
							t.Fatal("host read binding", grantErr)
						}
						if _, _, grantErr = GrantDeploymentHostReads(vmCtx, opts, role); grantErr == nil || probe.inserts != 4 {
							t.Fatal("host binding replay")
						}

					}
				})
			}
			path := filepath.Join(directory.Path(), "deployment-disk-"+operation+"-boot-disk.verified.json")
			if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
			if len(data.JSON()) != 0 {
				t.Fatal("changed boot predecessor accepted")
			}
		})
	}
}

func deploymentDiskImageFixture(t testing.TB, r provision.Request) json.RawMessage {
	t.Helper()
	selector, err := provision.BootImageRequest(r.Configuration, r.Account)
	if err != nil {
		t.Fatal(err)
	}
	image, err := json.Marshal(struct {
		ID           string              `json:"id"`
		Name         string              `json:"name"`
		SelfLink     string              `json:"selfLink"`
		Family       string              `json:"family"`
		Created      time.Time           `json:"creationTimestamp"`
		Status       string              `json:"status"`
		Architecture string              `json:"architecture"`
		Size         string              `json:"diskSizeGb"`
		Features     []map[string]string `json:"guestOsFeatures"`
	}{"12345", "example-image-v1", "https://www.googleapis.com/compute/v1/projects/" + selector.ImageProject + "/global/images/example-image-v1", selector.Family, r.Now.Add(-time.Hour), "READY", "X86_64", "10", []map[string]string{{"type": "UEFI_COMPATIBLE"}}})
	if err != nil {
		t.Fatal(err)
	}
	document, err := json.Marshal(struct {
		Schema   string          `json:"schema"`
		Project  string          `json:"imageProject"`
		Image    json.RawMessage `json:"image"`
		Observed time.Time       `json:"observedAt"`
		Until    time.Time       `json:"validUntil"`
	}{"BootImagePinV1", selector.ImageProject, image, r.Now, r.Now.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	return document
}
