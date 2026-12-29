// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

type custodyChainProbe struct{ routerControllerProbe }

func (p *custodyChainProbe) PrepareDeploymentResource(ctx context.Context, scope DeploymentOwnershipScope, r provision.NetworkCreationRequest, id string, e OwnershipEvidence, parents DeploymentPrivateNetworkEvidence) ([]byte, time.Time, error) {
	if ctx.Err() != nil || r.Project != scope.Project || len(r.Body) == 0 || !e.FreshAt(p.clock.Now()) || len(parents.JSON()) == 0 || !subnetStepUUID.MatchString(id) {
		return nil, time.Time{}, errors.New("invalid custody fixture preparation")
	}
	return []byte(`{"prepared":true}`), p.clock.Now().Add(time.Minute), nil
}

func deploymentCustodyChainFixture(t *testing.T) (DeploymentHostAccessEvidence, StateDirectory) {
	t.Helper()
	seed, seedProbe, owner, ctx := policySeedFixture(t, "", true)
	directory := fixtureStateDirectory(t)
	operation := seed.approval.Scope().OperationID
	ctx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	network := &networkStepProvider{clock: seedProbe.clock, directory: directory.Path(), operation: operation, cancel: cancel}
	subnet := &subnetStepProvider{clock: seedProbe.clock, directory: directory.Path(), operation: operation, resource: "subnet", cancel: cancel}
	parents, _, err := CreateDeploymentPrivateNetwork(ctx, DeploymentPrivateNetworkOptions{Owner: owner, Approval: seed.approval, Provider: &privateNetworkProbe{network, subnet, ""}, Directory: directory, Clock: seedProbe.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	probe := &custodyChainProbe{routerControllerProbe{clock: seedProbe.clock, directory: directory.Path(), operation: operation}}
	opts := DeploymentRouterOptions{Owner: owner, Approval: seed.approval, Provider: probe, Directory: directory, Clock: seedProbe.clock.Now}
	router, _, err := CreateDeploymentRouter(ctx, opts, parents)
	if err != nil {
		t.Fatal(err)
	}
	address, _, err := CreateDeploymentAddress(ctx, opts, parents, router)
	if err != nil {
		t.Fatal(err)
	}
	host, _, err := CreateDeploymentHostIdentity(ctx, opts, parents, address)
	if err != nil {
		t.Fatal(err)
	}
	transfer, _, err := CreateDeploymentTransferIdentity(ctx, opts, parents, host)
	if err != nil {
		t.Fatal(err)
	}
	firewall, _, err := CreateDeploymentAdminFirewall(ctx, opts, parents, transfer)
	if err != nil {
		t.Fatal(err)
	}
	diskProbe := &diskStepProvider{clock: seedProbe.clock, directory: directory.Path(), operation: operation, cancel: cancel}
	diskOpts := DeploymentDiskOptions{Owner: owner, Approval: seed.approval, Provider: diskProbe, Directory: directory, Clock: seedProbe.clock.Now}
	boot, _, err := CreateDeploymentBootDisk(ctx, diskOpts, firewall)
	if err != nil {
		t.Fatal(err)
	}
	data, _, err := CreateDeploymentDataDisk(ctx, diskOpts, boot)
	if err != nil {
		t.Fatal(err)
	}
	instance, _, err := CreateDeploymentInstance(ctx, opts, data)
	if err != nil {
		t.Fatal(err)
	}
	object, _, err := UploadDeploymentBootstrapExecutable(ctx, opts, instance)
	if err != nil {
		t.Fatal(err)
	}
	role, _, err := CreateDeploymentHostReadRole(ctx, opts, object)
	if err != nil {
		t.Fatal(err)
	}
	reads, _, err := GrantDeploymentHostReads(ctx, opts, role)
	if err != nil {
		t.Fatal(err)
	}
	return reads, directory
}

func TestDeploymentCustodyReadsRevalidateEveryAncestor(t *testing.T) {
	started := time.Now()
	evidence, directory := deploymentCustodyChainFixture(t)
	t.Log("chain construction through host reads", time.Since(started))
	want := evidence.JSON()
	if len(want) == 0 {
		t.Fatal("missing completed chain evidence")
	}
	paths, err := filepath.Glob(filepath.Join(directory.Path(), "*.json"))
	if err != nil || len(paths) < 50 {
		t.Fatal("incomplete network/disk/instance chain fixture", len(paths), err)
	}
	started = time.Now()
	for _, path := range paths {
		t.Run(filepath.Base(path), func(t *testing.T) {
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(`{}`), 0600); err != nil {
				t.Fatal(err)
			}
			if got := evidence.JSON(); len(got) != 0 {
				t.Fatal("changed ancestor accepted after prior successful read")
			}
			if err := os.WriteFile(path, original, 0600); err != nil {
				t.Fatal(err)
			}
			if got := evidence.JSON(); !bytes.Equal(got, want) {
				t.Fatal("restoring original bytes changed canonical evidence")
			}
		})
	}
	t.Log("ancestor tamper and restoration", len(paths), time.Since(started))
	got := evidence.JSON()
	got[0] ^= 1
	if !bytes.Equal(evidence.JSON(), want) {
		t.Fatal("returned bytes alias held evidence")
	}
}

func TestDeploymentCustodyReadPreservesIdentityAndCanonicalBytes(t *testing.T) {
	evidence, directory := deploymentCustodyChainFixture(t)
	want := evidence.JSON()
	step := evidence.step
	var records []json.RawMessage
	for _, kind := range []string{"intent", "result", "verification", "verified"} {
		path := filepath.Join(directory.Path(), "deployment-"+step.request.ResourceID+"-"+step.scope.OperationID+"-"+step.request.ResourceID+"."+kind+".json")
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, raw)
	}
	canonical, err := json.Marshal(struct {
		Schema  string
		Scope   DeploymentOwnershipScope
		Records []json.RawMessage
	}{step.schema + "CreationEvidenceV1", step.scope, records})
	if err != nil || len(want) == 0 || !bytes.Equal(want, canonical) {
		t.Fatal("original journal encoding changed", err)
	}
	path := filepath.Join(directory.Path(), "deployment-network-"+step.scope.OperationID+"-network.verified.json")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"permissions", "missing", "replacement", "symlink"} {
		t.Run(fault, func(t *testing.T) {
			retained := path + ".retained"
			if fault == "permissions" {
				if err := os.Chmod(path, 0644); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if err := os.Chmod(path, 0600); err != nil {
						t.Fatal(err)
					}
				}()
			} else {
				if err := os.Rename(path, retained); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
						t.Fatal(err)
					}
					if err := os.Rename(retained, path); err != nil {
						t.Fatal(err)
					}
				}()
				if fault == "replacement" {
					if err := os.WriteFile(path, original, 0600); err != nil {
						t.Fatal(err)
					}
				}
				if fault == "symlink" {
					if err := os.Symlink(retained, path); err != nil {
						t.Fatal(err)
					}
				}
			}
			if len(evidence.JSON()) != 0 {
				t.Fatal("changed ancestor identity accepted after successful read")
			}
		})
		if !bytes.Equal(evidence.JSON(), want) {
			t.Fatal("restoring original identity changed evidence")
		}
	}
	prior := bytes.Clone(step.priorJSON)
	step.priorJSON[0] ^= 1
	if len(evidence.JSON()) != 0 {
		t.Fatal("changed predecessor binding accepted")
	}
	step.priorJSON = prior
	parent := step.parent
	step.parent.owner = &DeploymentOwnership{}
	if len(evidence.JSON()) != 0 {
		t.Fatal("different parent owner accepted")
	}
	step.parent = parent
	var workers sync.WaitGroup
	for range 4 {
		workers.Go(func() {
			for range 4 {
				got := evidence.JSON()
				if !bytes.Equal(got, want) {
					t.Error("concurrent reader changed canonical evidence")
					return
				}
				got[0] ^= 1
			}
		})
	}
	workers.Wait()
	if !bytes.Equal(evidence.JSON(), want) {
		t.Fatal("reader bytes escaped into another traversal")
	}
}
