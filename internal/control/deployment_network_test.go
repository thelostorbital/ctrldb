// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

type networkStepProvider struct {
	clock             *coordinatorClock
	directory         string
	operation         string
	fault             string
	inserts, verifies int
	cancel            context.CancelFunc
}

func (p *networkStepProvider) RevalidateNetwork(_ context.Context, _ DeploymentOwnershipScope, r provision.NetworkCreationRequest, e OwnershipEvidence) (time.Time, error) {
	if !e.FreshAt(p.clock.Now()) {
		return time.Time{}, errors.New("stale")
	}
	r.Body[0] = '!' // Must not change stored intent.
	if len(r.IndirectResources) != 0 {
		r.IndirectResources[0] = "foreign"
	}
	if p.fault == "denied" {
		return time.Time{}, errors.New("denied")
	}
	if p.fault == "expired-before" {
		p.clock.Advance(time.Hour)
	}
	if p.fault == "authorization-missing" {
		return time.Time{}, nil
	}
	if p.fault == "authorization-expired" {
		return p.clock.Now(), nil
	}
	if p.fault == "authorization-short" || p.fault == "authorization-during-journal" {
		return p.clock.Now().Add(500 * time.Millisecond), nil
	}
	return p.clock.Now().Add(time.Minute), nil
}
func (p *networkStepProvider) InsertNetwork(ctx context.Context, r provision.NetworkCreationRequest, id string) ([]byte, error) {
	p.inserts++
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) > time.Minute {
		return nil, errors.New("unbounded authorization")
	}
	if p.fault == "authorization-short" && time.Until(deadline) > 500*time.Millisecond {
		return nil, errors.New("authorization deadline extended")
	}
	path := filepath.Join(p.directory, "deployment-network-"+p.operation+"-network.intent.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var intent struct {
		RequestID string
		Request   provision.NetworkCreationRequest
	}
	if json.Unmarshal(raw, &intent) != nil || intent.RequestID != id || !json.Valid(intent.Request.Body) || !json.Valid(r.Body) || len(intent.Request.IndirectResources) != 1 || intent.Request.IndirectResources[0] != "provider-created default routes" {
		return nil, errors.New("intent missing before dispatch")
	}
	p.clock.Advance(time.Second)
	if p.fault == "canceled" {
		p.cancel()
	}
	if p.fault == "expired-after" {
		p.clock.Advance(time.Hour)
	}
	if p.fault == "intent-replaced" {
		if err := os.Rename(path, path+".old"); err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, raw, 0600); err != nil {
			return nil, err
		}
	}
	if p.fault == "transport" {
		return []byte(`{"id":"12345"}`), errors.New("SYNTHETIC_SECRET_PROVIDER_ERROR")
	}
	return []byte(`{"id":"12345"}`), nil
}
func (p *networkStepProvider) VerifyNetwork(_ context.Context, _ provision.NetworkCreationRequest, _ string, raw []byte, _ time.Time) ([]byte, error) {
	p.verifies++
	if string(raw) != `{"id":"12345"}` {
		return nil, errors.New("response changed")
	}
	raw[0] = '!'
	if p.fault == "verification" {
		return nil, errors.New("verification failed")
	}
	if p.fault == "expired-verification" {
		p.clock.Advance(time.Hour)
	}
	if p.fault == "backward-verification" {
		p.clock.Advance(-time.Second)
	}
	return []byte(`{"originalNetworkId":"12345","verified":true}`), nil
}
func TestDeploymentNetworkPersistsOriginalAttemptAndNeverResends(t *testing.T) {
	for _, fault := range []string{"none", "denied", "authorization-missing", "authorization-expired", "authorization-short", "authorization-during-journal", "expired-before", "existing-intent", "existing-result", "existing-verified", "result-after-intent", "transport", "canceled", "expired-after", "intent-replaced", "verification", "expired-verification", "backward-verification"} {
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
			clock.Advance(time.Second)
			directory := fixtureStateDirectory(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			provider := &networkStepProvider{clock: clock, directory: directory.path, operation: o.Record.OperationID, fault: fault, cancel: cancel}
			request := provision.NetworkCreationRequest{ResourceID: "network", Collection: "networks", Project: o.Record.Project, IndirectResources: []string{"provider-created default routes"}, Body: json.RawMessage(`{"name":"example-network"}`)}
			stepClock := clock.Now
			if fault == "authorization-during-journal" || fault == "result-after-intent" {
				advanced := false
				stepClock = func() time.Time {
					intent := filepath.Join(directory.path, "deployment-network-"+o.Record.OperationID+"-network.intent.json")
					if _, err := os.Stat(intent); err == nil && !advanced {
						advanced = true
						if fault == "authorization-during-journal" {
							clock.Advance(time.Second)
						} else {
							path := filepath.Join(directory.path, "deployment-network-"+o.Record.OperationID+"-network.result.json")
							if err := os.WriteFile(path, []byte("existing"), 0600); err != nil {
								t.Fatal(err)
							}
						}
					}
					return clock.Now()
				}
			}
			step, err := newDeploymentNetworkStep(owner, request, directory, provider, stepClock)
			if err != nil {
				t.Fatal(err)
			}
			prefix := filepath.Join(directory.path, "deployment-network-"+o.Record.OperationID+"-network.")
			if strings.HasPrefix(fault, "existing-") {
				kind := strings.TrimPrefix(fault, "existing-")
				if err := os.WriteFile(prefix+kind+".json", []byte("existing"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			response, err := step.Execute(ctx)
			if fault == "none" {
				if err != nil {
					t.Fatal(err)
				}
				if _, err := os.Stat(prefix + "verified.json"); err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("failed step completed")
			}
			before := fault == "authorization-during-journal" || fault == "denied" || fault == "authorization-missing" || fault == "authorization-expired" || fault == "expired-before" || fault == "existing-intent" || fault == "existing-result" || fault == "existing-verified" || fault == "result-after-intent"
			expected := 1
			if before {
				expected = 0
			}
			if provider.inserts != expected {
				t.Fatal("unexpected insertion count", provider.inserts)
			}
			if !before && string(response) != `{"id":"12345"}` {
				t.Fatal("partial response lost")
			}
			if !before && fault != "intent-replaced" {
				raw, err := os.ReadFile(prefix + "result.json")
				if err != nil || strings.Contains(string(raw), "SYNTHETIC_SECRET") {
					t.Fatal("original result not safely saved", err)
				}
			}
			if fault != "none" && fault != "existing-verified" {
				if _, err := os.Stat(prefix + "verified.json"); !os.IsNotExist(err) {
					t.Fatal("failure marked verified")
				}
			}
			if _, err := step.Execute(context.Background()); err == nil || provider.inserts != expected {
				t.Fatal("step resent")
			}
		})
	}
}

func TestDeploymentNetworkRefusesWrongScopeBeforeProvider(t *testing.T) {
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
	provider := &networkStepProvider{clock: clock}
	valid := provision.NetworkCreationRequest{ResourceID: "network", Collection: "networks", Project: o.Record.Project, IndirectResources: []string{"provider-created default routes"}, Body: json.RawMessage(`{"name":"example-network"}`)}
	if _, err := newDeploymentNetworkStep(owner, valid, directory, provider, clock.Now); err != nil {
		t.Fatal("valid network step rejected", err)
	}
	for _, alter := range []func(*provision.NetworkCreationRequest){
		func(r *provision.NetworkCreationRequest) { r.Project = "foreign-project" },
		func(r *provision.NetworkCreationRequest) { r.ResourceID = "subnet" },
		func(r *provision.NetworkCreationRequest) { r.Collection = "subnetworks" },
		func(r *provision.NetworkCreationRequest) { r.Region = "us-central1" },
		func(r *provision.NetworkCreationRequest) { r.DependsOn = []string{"foreign"} },
		func(r *provision.NetworkCreationRequest) { r.IndirectResources = nil },
		func(r *provision.NetworkCreationRequest) { r.Body = []byte("invalid") },
	} {
		r := valid
		alter(&r)
		if _, err := newDeploymentNetworkStep(owner, r, directory, provider, clock.Now); err == nil {
			t.Fatal("invalid network scope admitted")
		}
	}
	if provider.inserts != 0 {
		t.Fatal("invalid scope dispatched")
	}
}
