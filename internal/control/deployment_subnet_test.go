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

type subnetStepProvider struct {
	clock                                 *coordinatorClock
	directory, operation, resource, fault string
	cancel                                context.CancelFunc
	prepares, inserts, verifies           int
	requestID                             string
	prepared                              []byte
	approvalUntil                         time.Time
}

var subnetStepUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func (p *subnetStepProvider) PrepareSubnet(ctx context.Context, scope DeploymentOwnershipScope, r provision.NetworkCreationRequest, id string, e OwnershipEvidence, parent DeploymentNetworkCreationEvidence) ([]byte, time.Time, error) {
	p.prepares++
	var custody struct {
		Schema                                 string
		Scope                                  DeploymentOwnershipScope
		Intent, Result, Verification, Verified json.RawMessage
	}
	if json.Unmarshal(parent.JSON(), &custody) != nil || custody.Schema != "DeploymentNetworkCreationEvidenceV1" || custody.Scope != scope || len(custody.Intent) == 0 || len(custody.Result) == 0 || len(custody.Verification) == 0 || len(custody.Verified) == 0 {
		return nil, time.Time{}, errors.New("original network custody missing")
	}
	if ctx.Err() != nil || !e.FreshAt(p.clock.Now()) || scope.Project != r.Project || !subnetStepUUID.MatchString(id) {
		return nil, time.Time{}, errors.New("invalid preparation context")
	}
	p.requestID = id
	r.Body[0] = '!'
	r.DependsOn[0] = "foreign"
	if p.fault == "denied" {
		return nil, time.Time{}, errors.New("SYNTHETIC_SECRET_DENIAL")
	}
	if p.fault == "expired-before" {
		p.clock.Advance(time.Hour)
	}
	until := p.clock.Now().Add(time.Minute)
	if p.fault == "expired-preparation" {
		until = p.clock.Now()
	}
	if p.fault == "missing-deadline" {
		until = time.Time{}
	}
	if p.fault == "journal-expiry" {
		until = p.clock.Now().Add(500 * time.Millisecond)
	}
	if p.fault == "long-deadline" {
		until = p.approvalUntil.Add(time.Hour)
	}
	raw := []byte(`{"requestId":"` + id + `","parentId":"2001"}`)
	if p.fault == "empty-preparation" {
		raw = nil
	}
	if p.fault == "bad-preparation" {
		raw = []byte(`{`)
	}
	if p.fault == "large-preparation" {
		raw = []byte(`{"padding":"` + strings.Repeat("a", 128<<10) + `"}`)
	}
	p.prepared = bytes.Clone(raw)
	return raw, until, nil
}
func (p *subnetStepProvider) InsertSubnet(ctx context.Context, r provision.NetworkCreationRequest, id string, prep []byte) ([]byte, error) {
	p.inserts++
	if ctx.Err() != nil || id != p.requestID || !bytes.Equal(prep, p.prepared) || !json.Valid(r.Body) || len(r.DependsOn) != 1 || r.DependsOn[0] != "network" {
		return nil, errors.New("preparation changed")
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return nil, errors.New("unbounded insert")
	}
	path := filepath.Join(p.directory, "deployment-subnet-"+p.operation+"-"+p.resource+".intent.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var intent struct {
		RequestID       string
		Request         provision.NetworkCreationRequest
		Preparation     []byte
		AuthorizedUntil time.Time
		DispatchedAt    time.Time
	}
	if json.Unmarshal(raw, &intent) != nil || (p.fault == "long-deadline" && !intent.AuthorizedUntil.Equal(p.approvalUntil)) || intent.RequestID != id || !bytes.Equal(intent.Preparation, p.prepared) || !json.Valid(intent.Request.Body) || len(intent.Request.IndirectResources) != 1 || intent.Request.IndirectResources[0] != "provider-created subnet routes" || intent.DispatchedAt.IsZero() || intent.AuthorizedUntil.IsZero() {
		return nil, errors.New("original intent absent")
	}
	if time.Until(deadline) > intent.AuthorizedUntil.Sub(intent.DispatchedAt) {
		return nil, errors.New("preparation deadline extended")
	}
	prep[0] = '!'
	r.Body[0] = '!'
	p.clock.Advance(time.Second)
	if p.fault == "transport" {
		return []byte(`{"id":"5001"}`), errors.New("SYNTHETIC_SECRET_PROVIDER_ERROR")
	}
	if p.fault == "cancel" {
		p.cancel()
	}
	if p.fault == "expired-after" {
		p.clock.Advance(time.Hour)
	}
	if p.fault == "replace-intent" {
		if os.Rename(path, path+".old") != nil {
			return nil, errors.New("rename")
		}
		if os.WriteFile(path, raw, 0600) != nil {
			return nil, errors.New("rewrite")
		}
	}
	return []byte(`{"id":"5001"}`), nil
}
func (p *subnetStepProvider) VerifySubnet(ctx context.Context, r provision.NetworkCreationRequest, id string, prep, response []byte, sent, received time.Time) ([]byte, error) {
	p.verifies++
	if ctx.Err() != nil || id != p.requestID || !bytes.Equal(prep, p.prepared) || string(response) != `{"id":"5001"}` || !received.After(sent) || !json.Valid(r.Body) {
		return nil, errors.New("original receipt changed")
	}
	raw, err := os.ReadFile(filepath.Join(p.directory, "deployment-subnet-"+p.operation+"-"+p.resource+".result.json"))
	if err != nil {
		return nil, err
	}
	var result struct {
		RequestID          string
		Response           []byte
		ReceivedAt         time.Time
		TransportSucceeded bool
	}
	if json.Unmarshal(raw, &result) != nil || result.RequestID != id || !bytes.Equal(result.Response, response) || !result.ReceivedAt.Equal(received) || !result.TransportSucceeded {
		return nil, errors.New("result missing before verification")
	}
	prep[0] = '!'
	response[0] = '!'
	if p.fault == "verify" {
		return nil, errors.New("SYNTHETIC_SECRET_VERIFY_ERROR")
	}
	if p.fault == "verify-partial" {
		return []byte(`{"schema":"DeploymentSubnetOperationObservedV1","operationId":"3001"}`), errors.New("SYNTHETIC_SECRET_VERIFY_ERROR")
	}
	if p.fault == "bad-proof" {
		return []byte(`{`), nil
	}
	if p.fault == "expired-verify" {
		p.clock.Advance(time.Hour)
	}
	if p.fault == "backward-verify" {
		p.clock.Advance(-time.Second)
	}
	return []byte(`{"verifiedSubnetId":"5001"}`), nil
}

func TestDeploymentSubnetOriginalAttemptAndNeverResends(t *testing.T) {
	for _, fault := range []string{"none", "restore-none", "long-deadline", "denied", "expired-before", "expired-preparation", "missing-deadline", "journal-expiry", "empty-preparation", "bad-preparation", "large-preparation", "existing-intent", "existing-result", "existing-verification", "existing-verified", "result-after-intent", "intent-replaced-before", "transport", "cancel", "expired-after", "replace-intent", "verify", "verify-partial", "bad-proof", "expired-verify", "backward-verify"} {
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
			parent := completedDeploymentNetworkFixture(t, owner, clock, directory)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			resource := "subnet"
			if fault == "restore-none" {
				resource = "restore-subnet"
			}
			p := &subnetStepProvider{clock: clock, directory: directory.path, operation: o.Record.OperationID, resource: resource, fault: fault, cancel: cancel, approvalUntil: *owner.original.Record.AuthorizationValidUntil}
			request := provision.NetworkCreationRequest{ResourceID: resource, Collection: "subnetworks", Project: o.Record.Project, Region: "us-central1", DependsOn: []string{"network"}, IndirectResources: []string{"provider-created subnet routes"}, Body: json.RawMessage(`{"name":"example-subnet"}`)}
			stepClock := clock.Now
			if fault == "journal-expiry" || fault == "result-after-intent" || fault == "intent-replaced-before" {
				advanced := false
				stepClock = func() time.Time {
					path := filepath.Join(directory.path, "deployment-subnet-"+o.Record.OperationID+"-"+resource+".intent.json")
					if _, err := os.Stat(path); err == nil && !advanced {
						advanced = true
						switch fault {
						case "journal-expiry":
							clock.Advance(time.Second)
						case "result-after-intent":
							if err := os.WriteFile(filepath.Join(directory.path, "deployment-subnet-"+o.Record.OperationID+"-"+resource+".result.json"), []byte("existing"), 0600); err != nil {
								t.Fatal(err)
							}
						case "intent-replaced-before":
							raw, err := os.ReadFile(path)
							if err != nil {
								t.Fatal(err)
							}
							if err := os.Rename(path, path+".old"); err != nil {
								t.Fatal(err)
							}
							if err := os.WriteFile(path, raw, 0600); err != nil {
								t.Fatal(err)
							}
						}
					}
					return clock.Now()
				}
			}
			step, err := newDeploymentSubnetStep(owner, parent, request, directory, p, stepClock)
			if err != nil {
				t.Fatal(err)
			}
			request.Body[0] = '!'
			request.DependsOn[0] = "foreign" // Caller cannot change captured request.
			prefix := filepath.Join(directory.path, "deployment-subnet-"+o.Record.OperationID+"-"+resource+".")
			if strings.HasPrefix(fault, "existing-") {
				kind := strings.TrimPrefix(fault, "existing-")
				if err := os.WriteFile(prefix+kind+".json", []byte("existing"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			response, err := step.Execute(ctx)
			before := map[string]bool{"denied": true, "expired-before": true, "expired-preparation": true, "missing-deadline": true, "journal-expiry": true, "empty-preparation": true, "bad-preparation": true, "large-preparation": true, "existing-intent": true, "existing-result": true, "existing-verification": true, "existing-verified": true, "result-after-intent": true, "intent-replaced-before": true}[fault]
			want := 1
			if before {
				want = 0
			}
			if p.inserts != want {
				t.Fatalf("insert count %d, want %d", p.inserts, want)
			}
			if strings.HasPrefix(fault, "existing-") && p.prepares != 0 {
				t.Fatal("existing journal reached provider preparation")
			}
			if err != nil && strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("provider diagnostic leaked")
			}
			if fault == "none" || fault == "restore-none" || fault == "long-deadline" {
				if err != nil {
					t.Fatal(err)
				}
				if _, err := os.Stat(prefix + "verified.json"); err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("failure completed")
			}
			if !before && string(response) != `{"id":"5001"}` {
				t.Fatal("original response lost")
			}
			if !before && fault != "replace-intent" {
				raw, readErr := os.ReadFile(prefix + "result.json")
				if readErr != nil || strings.Contains(string(raw), "SYNTHETIC_SECRET") {
					t.Fatal("original result not safely recorded", readErr)
				}
			}
			if fault == "verify-partial" {
				var attempt struct {
					Evidence  []byte
					Succeeded bool
				}
				raw, readErr := os.ReadFile(prefix + "verification.json")
				if readErr != nil || json.Unmarshal(raw, &attempt) != nil || attempt.Succeeded || !bytes.Contains(attempt.Evidence, []byte(`"operationId":"3001"`)) || strings.Contains(string(raw), "SYNTHETIC_SECRET") {
					t.Fatal("partial subnet operation evidence not safely journaled", readErr)
				}
			}
			if fault != "none" && fault != "restore-none" && fault != "long-deadline" && fault != "existing-verified" {
				if _, err := os.Stat(prefix + "verified.json"); !os.IsNotExist(err) {
					t.Fatal("failure marked verified")
				}
			}
			if _, err := step.Execute(context.Background()); err == nil || p.inserts != want {
				t.Fatal("step resent")
			}
		})
	}
}

func TestDeploymentSubnetRefusesWrongScopeBeforeProvider(t *testing.T) {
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
	p := &subnetStepProvider{clock: clock}
	valid := provision.NetworkCreationRequest{ResourceID: "subnet", Collection: "subnetworks", Project: o.Record.Project, Region: "us-central1", DependsOn: []string{"network"}, IndirectResources: []string{"provider-created subnet routes"}, Body: json.RawMessage(`{"name":"example-subnet"}`)}
	for _, alter := range []func(*provision.NetworkCreationRequest){
		func(r *provision.NetworkCreationRequest) { r.Project = "foreign-project" },
		func(r *provision.NetworkCreationRequest) { r.ResourceID = "network" },
		func(r *provision.NetworkCreationRequest) { r.Collection = "networks" },
		func(r *provision.NetworkCreationRequest) { r.Region = "" },
		func(r *provision.NetworkCreationRequest) { r.DependsOn = []string{"foreign"} },
		func(r *provision.NetworkCreationRequest) { r.IndirectResources = []string{"foreign"} },
		func(r *provision.NetworkCreationRequest) { r.Body = []byte("invalid") },
	} {
		r := valid
		alter(&r)
		if _, err := newDeploymentSubnetStep(owner, parent, r, directory, p, clock.Now); err == nil {
			t.Fatal("invalid subnet admitted")
		}
	}
	if p.prepares != 0 || p.inserts != 0 {
		t.Fatal("invalid scope reached provider")
	}
}
