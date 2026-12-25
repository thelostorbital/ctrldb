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
	"regexp"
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
	requestID         string
	prepared          []byte
}

var networkStepUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func (p *networkStepProvider) RevalidateNetwork(_ context.Context, scope DeploymentOwnershipScope, r provision.NetworkCreationRequest, id string, e OwnershipEvidence) ([]byte, time.Time, error) {
	if !e.FreshAt(p.clock.Now()) {
		return nil, time.Time{}, errors.New("stale")
	}
	if scope.Project != r.Project || !networkStepUUID.MatchString(id) {
		return nil, time.Time{}, errors.New("wrong preparation scope")
	}
	p.requestID = id
	prepared := []byte(`{"requestId":"` + id + `","project":"` + scope.Project + `"}`)
	if p.fault == "empty-preparation" {
		prepared = nil
	}
	if p.fault == "bad-preparation" {
		prepared = []byte(`{`)
	}
	if p.fault == "large-preparation" {
		prepared = []byte(`{"padding":"` + strings.Repeat("a", 128<<10) + `"}`)
	}
	p.prepared = bytes.Clone(prepared)
	r.Body[0] = '!' // Must not change stored intent.
	if len(r.IndirectResources) != 0 {
		r.IndirectResources[0] = "foreign"
	}
	if p.fault == "denied" {
		return nil, time.Time{}, errors.New("denied")
	}
	if p.fault == "expired-before" {
		p.clock.Advance(time.Hour)
	}
	if p.fault == "authorization-missing" {
		return prepared, time.Time{}, nil
	}
	if p.fault == "authorization-expired" {
		return prepared, p.clock.Now(), nil
	}
	if p.fault == "authorization-short" || p.fault == "authorization-during-journal" {
		return prepared, p.clock.Now().Add(500 * time.Millisecond), nil
	}
	return prepared, p.clock.Now().Add(time.Minute), nil
}
func (p *networkStepProvider) InsertNetwork(ctx context.Context, r provision.NetworkCreationRequest, id string, preparation []byte) ([]byte, error) {
	p.inserts++
	if id != p.requestID || !bytes.Equal(preparation, p.prepared) {
		return nil, errors.New("preparation changed")
	}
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
		RequestID   string
		Request     provision.NetworkCreationRequest
		Preparation []byte
	}
	if json.Unmarshal(raw, &intent) != nil || intent.RequestID != id || !bytes.Equal(intent.Preparation, p.prepared) || !json.Valid(intent.Request.Body) || !json.Valid(r.Body) || len(intent.Request.IndirectResources) != 1 || intent.Request.IndirectResources[0] != "provider-created default routes" {
		return nil, errors.New("intent missing before dispatch")
	}
	preparation[0] = '!'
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
func (p *networkStepProvider) VerifyNetwork(_ context.Context, _ provision.NetworkCreationRequest, id string, preparation, raw []byte, sent, received time.Time) ([]byte, error) {
	p.verifies++
	if id != p.requestID || !bytes.Equal(preparation, p.prepared) || string(raw) != `{"id":"12345"}` || received.Before(sent) {
		return nil, errors.New("response changed")
	}
	var result struct {
		RequestID          string
		Response           []byte
		ReceivedAt         time.Time
		TransportSucceeded bool
	}
	journal, err := os.ReadFile(filepath.Join(p.directory, "deployment-network-"+p.operation+"-network.result.json"))
	if err != nil || json.Unmarshal(journal, &result) != nil || result.RequestID != id || !bytes.Equal(result.Response, raw) || !result.ReceivedAt.Equal(received) || !result.TransportSucceeded {
		return nil, errors.New("original result not journaled")
	}
	preparation[0] = '!'
	raw[0] = '!'
	if p.fault == "verification" {
		return nil, errors.New("verification failed")
	}
	if p.fault == "verification-partial" {
		return []byte(`{"schema":"DeploymentNetworkOperationObservedV1","operationId":"9001"}`), errors.New("SYNTHETIC_SECRET_PROVIDER_ERROR")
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
	for _, fault := range []string{"none", "denied", "empty-preparation", "bad-preparation", "large-preparation", "authorization-missing", "authorization-expired", "authorization-short", "authorization-during-journal", "expired-before", "existing-intent", "existing-result", "existing-verification", "existing-verified", "result-after-intent", "transport", "canceled", "expired-after", "intent-replaced", "verification", "verification-partial", "expired-verification", "backward-verification"} {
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
			if _, handoffErr := step.creationEvidence(owner); (handoffErr == nil) != (fault == "none") {
				t.Fatal("network handoff disagrees with original completion", handoffErr)
			}
			before := fault == "authorization-during-journal" || fault == "denied" || fault == "empty-preparation" || fault == "bad-preparation" || fault == "large-preparation" || fault == "authorization-missing" || fault == "authorization-expired" || fault == "expired-before" || fault == "existing-intent" || fault == "existing-result" || fault == "existing-verification" || fault == "existing-verified" || fault == "result-after-intent"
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
			if fault == "verification-partial" {
				var attempt struct {
					Evidence  []byte
					Succeeded bool
				}
				raw, readErr := os.ReadFile(prefix + "verification.json")
				if readErr != nil || json.Unmarshal(raw, &attempt) != nil || attempt.Succeeded || !bytes.Contains(attempt.Evidence, []byte(`"operationId":"9001"`)) || strings.Contains(string(raw), "SYNTHETIC_SECRET") {
					t.Fatal("partial original operation evidence not safely journaled", readErr)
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
