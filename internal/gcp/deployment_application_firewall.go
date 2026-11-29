// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

var errApplicationFirewall = errors.New("application firewall incomplete; preserve records and investigate; nothing is retried or replaced")

// applicationFirewallBody mirrors the reviewed plan request: declared VM
// identities may reach the database host identity on TCP 27017, logged.
type applicationFirewallBody struct {
	Name                  string   `json:"name"`
	Network               string   `json:"network"`
	Direction             string   `json:"direction"`
	Priority              int      `json:"priority"`
	Disabled              bool     `json:"disabled"`
	SourceServiceAccounts []string `json:"sourceServiceAccounts"`
	TargetServiceAccounts []string `json:"targetServiceAccounts"`
	Allowed               []struct {
		Protocol string   `json:"IPProtocol"`
		Ports    []string `json:"ports"`
	} `json:"allowed"`
	LogConfig struct {
		Enable bool `json:"enable"`
	} `json:"logConfig"`
}

// sdkApplicationFirewallTarget uses the fixed firewall insert program; its
// own validity admits only the application rule shape, never broader ones.
type sdkApplicationFirewallTarget struct {
	Account   string          `json:"account"`
	Project   string          `json:"project"`
	RequestID string          `json:"requestId"`
	NetworkID string          `json:"networkId"`
	Body      json.RawMessage `json:"body"`
}

func (t sdkApplicationFirewallTarget) valid() bool {
	if !accountPattern.MatchString(t.Account) || !iamProjectIDPattern.MatchString(t.Project) || !diskInsertRequestID.MatchString(t.RequestID) || !validNetworkID(t.NetworkID) || len(t.Body) == 0 || len(t.Body) > 16<<10 {
		return false
	}
	var b applicationFirewallBody
	if decodeProviderJSON(t.Body, &b, false) != nil {
		return false
	}
	canonical, err := json.Marshal(b)
	network := strings.TrimPrefix(b.Network, "projects/"+t.Project+"/global/networks/")
	if err != nil || !bytes.Equal(canonical, t.Body) || !networkNamePattern.MatchString(b.Name) || network == b.Network || !networkNamePattern.MatchString(network) || b.Direction != "INGRESS" || b.Priority != 1000 || b.Disabled || len(b.SourceServiceAccounts) == 0 || len(b.SourceServiceAccounts) > 10 || len(b.TargetServiceAccounts) != 1 || len(b.Allowed) != 1 || b.Allowed[0].Protocol != "tcp" || !slices.Equal(b.Allowed[0].Ports, []string{"27017"}) || !b.LogConfig.Enable {
		return false
	}
	suffix := "@" + t.Project + ".iam.gserviceaccount.com"
	for _, account := range append(slices.Clone(b.SourceServiceAccounts), b.TargetServiceAccounts...) {
		if _, ok := iamServiceAccountID(account); !ok || !strings.HasSuffix(account, suffix) {
			return false
		}
	}
	return !slices.Contains(b.SourceServiceAccounts, b.TargetServiceAccounts[0])
}

// DeploymentApplicationFirewall records the verified rule.
type DeploymentApplicationFirewall struct {
	Schema    string          `json:"schema"`
	Name      string          `json:"name"`
	ID        string          `json:"id"`
	Operation string          `json:"operation"`
	Readback  json.RawMessage `json:"readback"`
}

// createApplicationFirewall runs once after the DR copy. The reviewed rule's
// sources must be exactly the access consumers and its target the original
// host identity before the core checks absence and dispatches once.
func (r *approvedDeploymentPrerequisites) createApplicationFirewall(ctx context.Context) (result DeploymentApplicationFirewall, err error) {
	if r == nil || r.provider == nil || ctx == nil || ctx.Err() != nil {
		return result, errApplicationFirewall
	}
	p := r.provider
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failed || p.applicationFirewallStarted || p.phase != "dr-transfer-created" || p.escrow == nil {
		return result, errApplicationFirewall
	}
	p.applicationFirewallStarted = true
	defer func() {
		if err != nil {
			p.failed = true
			_ = p.owner.manager.Stop(context.Background())
			err = fmt.Errorf("%w; %s", err, p.stage)
		}
	}()
	g := p.owner.storage.gate
	c := p.owner.store.read
	scope := g.approval.Scope()
	p.stage = "application firewall review"
	request, err := p.plan.ApplicationFirewallRequest(c.clock().UTC())
	if err != nil {
		return result, errApplicationFirewall
	}
	var body applicationFirewallBody
	if decodeProviderJSON(request.Body, &body, false) != nil {
		return result, errApplicationFirewall
	}
	if err := applicationFirewallMatchesAccess(body, p.escrow.access, p.identities["host-identity"].Email, scope.Project, p.parent.networkName); err != nil {
		return result, err
	}
	common, _, err := c.readSDKIdentity(ctx, p.owner.store.runtime, commandContext{account: scope.Account, project: scope.Project})
	if err != nil || common.projectNumber != g.guard.ProjectNumber {
		return result, errApplicationFirewall
	}
	p.stage = "application firewall permission"
	reader, err := c.prepareBackupAccessReader(ctx, common)
	if err != nil {
		return result, err
	}
	probe := backupAccessProbe{Probe: IAMProbe{StepID: "application-firewall", Principal: scope.Account, Permission: "compute.firewalls.create", FullResourceName: "//cloudresourcemanager.googleapis.com/projects/" + scope.Project, ResourceName: "projects/" + scope.Project, ResourceType: "cloudresourcemanager.googleapis.com/Project", ResourceService: "cloudresourcemanager.googleapis.com"}, Expectation: backupAccessGranted}
	if _, err := reader.readDecision(ctx, probe); err != nil {
		return result, err
	}
	ops := applicationFirewallOperations{
		absence:  func(name string) ([]byte, error) { return c.readApplicationFirewallAbsence(ctx, common, name) },
		now:      func() time.Time { return c.clock().UTC() },
		wait:     waitMonitoring,
		stage:    func(stage string) { p.stage = stage },
		readback: func(name string) ([]byte, error) { return c.readApplicationFirewall(ctx, common, name) },
		operation: func(name string) ([]byte, error) {
			return c.readApplicationFirewallOperation(ctx, common, name)
		},
		insert: func(body []byte) ([]byte, error) {
			id, err := newMonitoringRequestID()
			if err != nil {
				return nil, errApplicationFirewall
			}
			target := sdkApplicationFirewallTarget{Account: scope.Account, Project: scope.Project, RequestID: id, NetworkID: p.parent.networkID, Body: bytes.Clone(body)}
			if !target.valid() {
				return nil, errApplicationFirewall
			}
			ownership, err := p.owner.binding.Observe(ctx)
			if err != nil {
				return nil, errApplicationFirewall
			}
			if p.until, err = p.admitResource(ctx, scope, "application-firewall", id, target, ownership); err != nil {
				return nil, err
			}
			if g.journal.write("application-firewall-intent", target) != nil || !p.current(ctx) {
				return nil, errApplicationFirewall
			}
			p.stage = "application firewall single dispatch"
			var raw []byte
			if c.googleIdentity != nil {
				raw, err = c.googleIdentity.insertFirewall(ctx, target.Account, target.Project, target.RequestID, target.NetworkID, target.Body, "ApplicationFirewallInsertFailureV1")
				if err != nil {
					err = errApplicationFirewall
				}
			} else {
				raw, err = c.boundary.insertApplicationFirewall(ctx, p.owner.store.runtime, target)
			}
			if recordErr := g.journal.write("application-firewall-result", struct {
				Response  json.RawMessage
				Succeeded bool
			}{json.RawMessage(validJSONOrNull(raw)), err == nil}); recordErr != nil || err != nil {
				return nil, errApplicationFirewall
			}
			return raw, nil
		},
	}
	result, err = installApplicationFirewall(ctx, ops, body, scope.Project)
	if err != nil {
		return result, err
	}
	if g.journal.write("application-firewall-verified", result) != nil || !p.current(ctx) {
		return result, errApplicationFirewall
	}
	p.phase = "application-firewall-verified"
	return result, nil
}

// applicationFirewallOperations isolates provider effects so the ordering,
// absence, single-dispatch and readback rules are testable without GCP.
type applicationFirewallOperations struct {
	absence   func(name string) ([]byte, error)
	now       func() time.Time
	wait      func(context.Context, time.Duration) error
	stage     func(string)
	readback  func(name string) ([]byte, error)
	operation func(name string) ([]byte, error)
	insert    func(body []byte) ([]byte, error)
}

// installApplicationFirewall requires the rule to be absent, inserts it once,
// waits for that original operation and reads the rule back twice.
func installApplicationFirewall(ctx context.Context, ops applicationFirewallOperations, body applicationFirewallBody, project string) (result DeploymentApplicationFirewall, err error) {
	canonical, err := json.Marshal(body)
	if err != nil {
		return result, errApplicationFirewall
	}
	ops.stage("application firewall absence")
	found, err := ops.absence(body.Name)
	var items []json.RawMessage
	if err != nil || decodeProviderJSON(found, &items, false) != nil || items == nil || len(items) != 0 {
		return result, errApplicationFirewall
	}
	raw, err := ops.insert(canonical)
	if err != nil {
		return result, errApplicationFirewall
	}
	var operation struct {
		Name       string `json:"name"`
		TargetLink string `json:"targetLink"`
		TargetID   string `json:"targetId"`
	}
	if json.Unmarshal(raw, &operation) != nil || operation.Name == "" || !strings.HasSuffix(operation.TargetLink, "/projects/"+project+"/global/firewalls/"+body.Name) || !validNetworkID(operation.TargetID) {
		return result, errApplicationFirewall
	}
	ops.stage("application firewall original operation")
	deadline := ops.now().Add(2 * time.Minute)
	for {
		out, err := ops.operation(operation.Name)
		var op struct {
			Name   string          `json:"name"`
			Status string          `json:"status"`
			Error  json.RawMessage `json:"error"`
		}
		if err != nil || json.Unmarshal(out, &op) != nil || op.Name != operation.Name || (len(op.Error) != 0 && string(op.Error) != "null") {
			return result, errApplicationFirewall
		}
		if op.Status == "DONE" {
			break
		}
		if !ops.now().Add(2 * time.Second).Before(deadline) {
			return result, errApplicationFirewall
		}
		if err := ops.wait(ctx, 2*time.Second); err != nil {
			return result, errApplicationFirewall
		}
	}
	ops.stage("application firewall readback")
	var previous []byte
	for pass := 0; pass < 2; pass++ {
		out, err := ops.readback(body.Name)
		if err != nil {
			return result, errApplicationFirewall
		}
		current, err := matchApplicationFirewall(out, body, operation.TargetID)
		if err != nil || (pass > 0 && !bytes.Equal(previous, current)) {
			return result, errApplicationFirewall
		}
		previous = current
	}
	return DeploymentApplicationFirewall{Schema: "DeploymentApplicationFirewallV1", Name: body.Name, ID: operation.TargetID, Operation: operation.Name, Readback: previous}, nil
}

// applicationFirewallMatchesAccess binds the reviewed rule to the access
// configuration: sources are exactly the access consumers and the target is
// the original host identity on the original network.
func applicationFirewallMatchesAccess(body applicationFirewallBody, access host.AccessConfiguration, hostEmail, project, network string) error {
	readers := []string{}
	for _, member := range access.CAReaders() {
		readers = append(readers, strings.TrimPrefix(member, "serviceAccount:"))
	}
	slices.Sort(readers)
	sources := slices.Clone(body.SourceServiceAccounts)
	slices.Sort(sources)
	if hostEmail == "" || !slices.Equal(sources, readers) || !slices.Equal(body.TargetServiceAccounts, []string{hostEmail}) || body.Network != "projects/"+project+"/global/networks/"+network {
		return errApplicationFirewall
	}
	return nil
}

// matchApplicationFirewall accepts only the exact reviewed rule created by
// the original operation; any source range, tag or deny entry would widen or
// change the reviewed boundary.
func matchApplicationFirewall(raw []byte, want applicationFirewallBody, id string) ([]byte, error) {
	var got struct {
		ID                    string   `json:"id"`
		Name                  string   `json:"name"`
		Network               string   `json:"network"`
		Direction             string   `json:"direction"`
		Priority              int      `json:"priority"`
		Disabled              bool     `json:"disabled"`
		SourceServiceAccounts []string `json:"sourceServiceAccounts"`
		TargetServiceAccounts []string `json:"targetServiceAccounts"`
		SourceRanges          []string `json:"sourceRanges"`
		SourceTags            []string `json:"sourceTags"`
		TargetTags            []string `json:"targetTags"`
		Denied                []any    `json:"denied"`
		Allowed               []struct {
			Protocol string   `json:"IPProtocol"`
			Ports    []string `json:"ports"`
		} `json:"allowed"`
		LogConfig struct {
			Enable bool `json:"enable"`
		} `json:"logConfig"`
	}
	if json.Unmarshal(raw, &got) != nil || got.ID != id || got.Name != want.Name || !strings.HasSuffix(got.Network, "/"+want.Network) || got.Direction != want.Direction || got.Priority != want.Priority || got.Disabled || len(got.SourceRanges) != 0 || len(got.SourceTags) != 0 || len(got.TargetTags) != 0 || len(got.Denied) != 0 || !got.LogConfig.Enable || len(got.Allowed) != 1 || got.Allowed[0].Protocol != "tcp" || !slices.Equal(got.Allowed[0].Ports, []string{"27017"}) {
		return nil, errApplicationFirewall
	}
	sources := slices.Clone(got.SourceServiceAccounts)
	wanted := slices.Clone(want.SourceServiceAccounts)
	slices.Sort(sources)
	slices.Sort(wanted)
	if !slices.Equal(sources, wanted) || !slices.Equal(got.TargetServiceAccounts, want.TargetServiceAccounts) {
		return nil, errApplicationFirewall
	}
	return json.Marshal(got)
}
