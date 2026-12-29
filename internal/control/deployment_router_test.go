// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

type routerControllerProbe struct {
	clock                       *coordinatorClock
	directory, operation, fault string
	inserts                     int
}

func (p *routerControllerProbe) PrepareDeploymentResource(ctx context.Context, scope DeploymentOwnershipScope, r provision.NetworkCreationRequest, id string, e OwnershipEvidence, parents DeploymentPrivateNetworkEvidence) ([]byte, time.Time, error) {
	if ctx.Err() != nil || !e.FreshAt(p.clock.Now()) || (r.ResourceID != "router" && r.ResourceID != "address" && r.ResourceID != "host-identity" && r.ResourceID != "transfer-identity" && r.ResourceID != "admin-firewall" && r.ResourceID != "instance" && r.ResourceID != "bootstrap-object" && r.ResourceID != "host-read-role" && r.ResourceID != "host-read-binding") || len(parents.JSON()) == 0 || !subnetStepUUID.MatchString(id) {
		return nil, time.Time{}, errors.New("invalid preparation")
	}
	if p.fault == "tamper-transfer" {
		if err := os.WriteFile(filepath.Join(p.directory, "deployment-transfer-identity-"+p.operation+"-transfer-identity.verified.json"), []byte("{}"), 0600); err != nil {
			return nil, time.Time{}, err
		}
	}
	if p.fault == "tamper-address" {
		if err := os.WriteFile(filepath.Join(p.directory, "deployment-address-"+p.operation+"-address.verified.json"), []byte("{}"), 0600); err != nil {
			return nil, time.Time{}, err
		}
	}
	if p.fault == "tamper-router" {
		if err := os.WriteFile(filepath.Join(p.directory, "deployment-router-"+p.operation+"-router.verified.json"), []byte("{}"), 0600); err != nil {
			return nil, time.Time{}, err
		}
	}
	if p.fault == "tamper-primary" {
		if err := os.WriteFile(filepath.Join(p.directory, "deployment-subnet-"+p.operation+"-subnet.verified.json"), []byte("{}"), 0600); err != nil {
			return nil, time.Time{}, err
		}
	}
	if p.fault == "expired-preparation" {
		return []byte(`{"prepared":true}`), p.clock.Now(), nil
	}
	return []byte(`{"prepared":true}`), p.clock.Now().Add(time.Minute), nil
}
func (p *routerControllerProbe) InsertDeploymentResource(ctx context.Context, r provision.NetworkCreationRequest, id string, prep []byte) ([]byte, error) {
	p.inserts++
	raw, err := os.ReadFile(filepath.Join(p.directory, "deployment-"+r.ResourceID+"-"+p.operation+"-"+r.ResourceID+".intent.json"))
	if err != nil || !bytes.Contains(raw, []byte(id)) || ctx.Err() != nil {
		return nil, errors.New("intent missing")
	}
	p.clock.Advance(time.Second)
	if p.fault == "uncertain" {
		return []byte(`{"id":"4001"}`), errors.New("uncertain")
	}
	return []byte(`{"id":"4001"}`), nil
}
func (p *routerControllerProbe) VerifyDeploymentResource(ctx context.Context, r provision.NetworkCreationRequest, id string, prep, response []byte, sent, received time.Time) ([]byte, error) {
	if p.fault == "verify-secret" {
		return []byte(`{"operation":"4001"}`), errors.New("SYNTHETIC_SECRET")
	}
	return []byte(`{"verified":true}`), nil
}
func TestDeploymentRouterRequiresOriginalDependenciesAndSingleAttempt(t *testing.T) {
	for _, fault := range []string{"none", "tamper-primary", "uncertain", "expired", "expired-preparation", "canceled", "missing-parents", "verify-secret"} {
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
			probe := &routerControllerProbe{clock: seedProbe.clock, directory: directory.Path(), operation: seed.approval.Scope().OperationID, fault: fault}
			switch fault {
			case "expired":
				seedProbe.clock.Advance(time.Hour)
			case "canceled":
				cancel()
			case "missing-parents":
				parents = DeploymentPrivateNetworkEvidence{}
			}
			opts := DeploymentRouterOptions{Owner: owner, Approval: seed.approval, Provider: probe, Directory: directory, Clock: seedProbe.clock.Now}
			result, response, err := CreateDeploymentRouter(ctx, opts, parents)
			if (err == nil) != (fault == "none") {
				t.Fatal("result", err)
			}
			want := 0
			if fault == "none" || fault == "uncertain" || fault == "verify-secret" {
				want = 1
			}
			if probe.inserts != want {
				t.Fatal("unexpected writes", probe.inserts)
			}
			if fault == "verify-secret" {
				if !strings.Contains(err.Error(), "provider callback") || strings.Contains(err.Error(), "SYNTHETIC_SECRET") || string(response) != `{"id":"4001"}` {
					t.Fatal("verification diagnostic lost stage, response or secrecy", err)
				}
				attempt, readErr := os.ReadFile(filepath.Join(directory.Path(), "deployment-router-"+probe.operation+"-router.verification.json"))
				if readErr != nil || !bytes.Contains(attempt, []byte(`"Succeeded":false`)) {
					t.Fatal("failed verification attempt was not retained", readErr)
				}
			}
			if fault == "uncertain" && string(response) != `{"id":"4001"}` {
				t.Fatal("lost uncertain response")
			}
			if fault == "none" {
				if len(result.JSON()) == 0 {
					t.Fatal("missing completion evidence")
				}
				if _, _, err := CreateDeploymentRouter(ctx, opts, parents); err == nil || probe.inserts != 1 {
					t.Fatal("replayed original attempt")
				}
				if err := os.WriteFile(filepath.Join(directory.Path(), "deployment-router-"+probe.operation+"-router.verified.json"), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
				if len(result.JSON()) != 0 {
					t.Fatal("changed router journal accepted")
				}
			} else if len(result.JSON()) != 0 {
				t.Fatal("failed operation granted completion")
			}
		})
	}
}

func TestDeploymentAddressRequiresOriginalDependenciesAndSingleAttempt(t *testing.T) {
	for _, fault := range []string{"none", "tamper-primary", "tamper-router", "missing-router", "uncertain", "expired", "canceled", "missing-parents"} {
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
			prior, _, err := CreateDeploymentRouter(ctx, DeploymentRouterOptions{Owner: owner, Approval: seed.approval, Provider: &routerControllerProbe{clock: seedProbe.clock, directory: directory.Path(), operation: seed.approval.Scope().OperationID}, Directory: directory, Clock: seedProbe.clock.Now}, parents)
			if err != nil {
				t.Fatal(err)
			}
			if fault == "missing-router" {
				prior = DeploymentRouterEvidence{}
			}

			probe := &routerControllerProbe{clock: seedProbe.clock, directory: directory.Path(), operation: seed.approval.Scope().OperationID, fault: fault}
			switch fault {
			case "expired":
				seedProbe.clock.Advance(time.Hour)
			case "canceled":
				cancel()
			case "missing-parents":
				parents = DeploymentPrivateNetworkEvidence{}
			}
			opts := DeploymentRouterOptions{Owner: owner, Approval: seed.approval, Provider: probe, Directory: directory, Clock: seedProbe.clock.Now}
			result, response, err := CreateDeploymentAddress(ctx, opts, parents, prior)
			if (err == nil) != (fault == "none") {
				t.Fatal("result", err)
			}
			want := 0
			if fault == "none" || fault == "uncertain" {
				want = 1
			}
			if probe.inserts != want {
				t.Fatal("unexpected writes", probe.inserts)
			}
			if fault == "uncertain" && string(response) != `{"id":"4001"}` {
				t.Fatal("lost uncertain response")
			}
			if fault == "none" {
				if len(result.JSON()) == 0 {
					t.Fatal("missing completion evidence")
				}
				if _, _, err := CreateDeploymentAddress(ctx, opts, parents, prior); err == nil || probe.inserts != 1 {
					t.Fatal("replayed original attempt")
				}
				if err := os.WriteFile(filepath.Join(directory.Path(), "deployment-address-"+probe.operation+"-address.verified.json"), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
				if len(result.JSON()) != 0 {
					t.Fatal("changed router journal accepted")
				}
			} else if len(result.JSON()) != 0 {
				t.Fatal("failed operation granted completion")
			}
		})
	}
}
