// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

//go:embed service_usage_read.py
var sdkServiceUsageReadProgram string

//go:embed service_usage_enable.py
var serviceUsageEnableProgram string

var errDeploymentServices = errors.New("deployment API enablement incomplete; preserve records and investigate; nothing is retried")

var (
	serviceNamePattern      = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}\.googleapis\.com$`)
	serviceOperationPattern = regexp.MustCompile(`^operations/[A-Za-z0-9._-]{1,200}$`)
)

// serviceUsagePollInterval and serviceUsageWait bound the read-only wait for
// one batch enable operation.
var serviceUsagePollInterval = 5 * time.Second

const serviceUsageWait = 5 * time.Minute

type serviceUsageReadTarget struct {
	Account       string   `json:"account"`
	Project       string   `json:"project"`
	ProjectNumber string   `json:"projectNumber"`
	Services      []string `json:"services,omitempty"`
	Operation     string   `json:"operation,omitempty"`
}

func validServiceList(services []string) bool {
	if len(services) == 0 || len(services) > 20 || !slices.IsSorted(services) || len(slices.Compact(slices.Clone(services))) != len(services) {
		return false
	}
	for _, s := range services {
		if !serviceNamePattern.MatchString(s) {
			return false
		}
	}
	return true
}

func (t serviceUsageReadTarget) valid() bool {
	if !accountPattern.MatchString(t.Account) || !runProjectPattern.MatchString(t.Project) || !iamUniqueIDPattern.MatchString(t.ProjectNumber) {
		return false
	}
	if t.Operation != "" {
		return t.Services == nil && serviceOperationPattern.MatchString(t.Operation)
	}
	return validServiceList(t.Services)
}

type serviceUsageEnableTarget struct {
	Account       string   `json:"account"`
	Project       string   `json:"project"`
	ProjectNumber string   `json:"projectNumber"`
	RequestID     string   `json:"requestId"`
	Services      []string `json:"services"`
}

// valid admits only members of the reviewed deployment list.
func (t serviceUsageEnableTarget) valid() bool {
	if !accountPattern.MatchString(t.Account) || !runProjectPattern.MatchString(t.Project) || !iamUniqueIDPattern.MatchString(t.ProjectNumber) || !diskInsertRequestID.MatchString(t.RequestID) || !validServiceList(t.Services) {
		return false
	}
	reviewed := provision.DeploymentServices()
	for _, s := range t.Services {
		if !slices.Contains(reviewed, s) {
			return false
		}
	}
	return true
}

func parseServiceStates(raw []byte, t serviceUsageReadTarget) (map[string]string, error) {
	var w struct {
		serviceUsageReadTarget
		Schema string            `json:"schema"`
		States map[string]string `json:"states"`
	}
	if !t.valid() || t.Operation != "" || len(raw) > 64<<10 || json.Unmarshal(raw, &w) != nil || w.Schema != "ServiceUsageV1" || w.Account != t.Account || w.Project != t.Project || w.ProjectNumber != t.ProjectNumber || !slices.Equal(w.Services, t.Services) || len(w.States) != len(t.Services) {
		return nil, errDeploymentServices
	}
	for _, s := range t.Services {
		if state := w.States[s]; state != "ENABLED" && state != "DISABLED" {
			return nil, errDeploymentServices
		}
	}
	return w.States, nil
}

func parseServiceOperation(raw []byte, t serviceUsageReadTarget) (done, failed bool, err error) {
	var w struct {
		serviceUsageReadTarget
		Schema string `json:"schema"`
		Done   *bool  `json:"done"`
		Failed *bool  `json:"failed"`
	}
	if !t.valid() || t.Operation == "" || len(raw) > 64<<10 || json.Unmarshal(raw, &w) != nil || w.Schema != "ServiceUsageV1" || w.Account != t.Account || w.Project != t.Project || w.ProjectNumber != t.ProjectNumber || w.Operation != t.Operation || w.Services != nil || w.Done == nil || w.Failed == nil {
		return false, false, errDeploymentServices
	}
	return *w.Done, *w.Failed, nil
}

// DeploymentServicesEvidence lists the reviewed services and which of them
// this apply enabled. It is never disable authority.
type DeploymentServicesEvidence struct {
	Schema   string   `json:"schema"`
	Services []string `json:"services"`
	Enabled  []string `json:"enabled"`
}

// enableDeploymentServices observes the reviewed services and enables only
// the missing ones with one admitted batch request, then waits for the
// provider operation and independently observes every service enabled. It
// runs once, before any network resource, under the original ownership.
func (p *approvedPrivateNetwork) enableDeploymentServices(ctx context.Context) (evidence DeploymentServicesEvidence, err error) {
	if p == nil || ctx == nil || ctx.Err() != nil {
		return evidence, errDeploymentServices
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failed || p.servicesStarted || p.phase != "" {
		return evidence, errDeploymentServices
	}
	p.servicesStarted = true
	defer func() {
		if err != nil {
			p.failed = true
			err = fmt.Errorf("%w; %s", err, p.stage)
		}
	}()
	g := p.owner.storage.gate
	c := p.owner.store.read
	scope := g.approval.Scope()
	p.stage = "deployment API identity"
	common, _, err := c.readSDKIdentity(ctx, p.owner.store.runtime, commandContext{account: scope.Account, project: scope.Project})
	if err != nil || common.projectNumber != g.guard.ProjectNumber {
		return evidence, errDeploymentServices
	}
	services := provision.DeploymentServices()
	read := func(t serviceUsageReadTarget) ([]byte, error) {
		request := runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: c.commandTimeout, StdoutLimitBytes: 64 << 10, StderrLimitBytes: readStderrLimit}
		if c.googleIdentity != nil {
			bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
			defer cancel()
			return c.googleIdentity.serviceUsageObservation(bounded, t)
		}
		out, err := c.boundary.runSDKServiceUsage(ctx, request, p.owner.store.runtime, t)
		if err != nil || out.Stderr.String() != "" {
			return nil, errDeploymentServices
		}
		return out.Stdout, nil
	}
	stateTarget := serviceUsageReadTarget{Account: scope.Account, Project: scope.Project, ProjectNumber: common.projectNumber, Services: services}
	observe := func() (map[string]string, error) {
		raw, err := read(stateTarget)
		if err != nil {
			return nil, err
		}
		return parseServiceStates(raw, stateTarget)
	}
	p.stage = "deployment API observation"
	states, err := observe()
	if err != nil {
		return evidence, err
	}
	missing := []string{}
	for _, s := range services {
		if states[s] != "ENABLED" {
			missing = append(missing, s)
		}
	}
	evidence = DeploymentServicesEvidence{Schema: "DeploymentServicesV1", Services: services, Enabled: missing}
	if len(missing) > 0 {
		if err := p.dispatchServiceEnable(ctx, common, missing, read); err != nil {
			return evidence, err
		}
		p.stage = "deployment API readback"
		states, err = observe()
		if err != nil {
			return evidence, err
		}
		for _, s := range services {
			if states[s] != "ENABLED" {
				return evidence, errDeploymentServices
			}
		}
	}
	if g.journal.write("deployment-apis-verified", evidence) != nil {
		return evidence, errDeploymentServices
	}
	p.servicesVerified = true
	return evidence, nil
}

func (p *approvedPrivateNetwork) dispatchServiceEnable(ctx context.Context, common commandContext, missing []string, read func(serviceUsageReadTarget) ([]byte, error)) error {
	g := p.owner.storage.gate
	c := p.owner.store.read
	scope := g.approval.Scope()
	p.stage = "deployment API permission"
	reader, err := c.prepareBackupAccessReader(ctx, common)
	if err != nil {
		return err
	}
	probe := backupAccessProbe{Probe: IAMProbe{StepID: "deployment-apis", Principal: scope.Account, Permission: "serviceusage.services.enable", FullResourceName: "//cloudresourcemanager.googleapis.com/projects/" + scope.Project, ResourceName: "projects/" + scope.Project, ResourceType: "cloudresourcemanager.googleapis.com/Project", ResourceService: "cloudresourcemanager.googleapis.com"}, Expectation: backupAccessGranted}
	if _, err := reader.readDecision(ctx, probe); err != nil {
		return err
	}
	id, err := newMonitoringRequestID()
	if err != nil {
		return errDeploymentServices
	}
	target := serviceUsageEnableTarget{Account: scope.Account, Project: scope.Project, ProjectNumber: common.projectNumber, RequestID: id, Services: missing}
	if !target.valid() {
		return errDeploymentServices
	}
	p.stage = "deployment API admission"
	ownership, err := p.owner.binding.Observe(ctx)
	if err != nil {
		return errDeploymentServices
	}
	if p.until, err = p.admitResource(ctx, scope, "deployment-apis", id, target, ownership); err != nil {
		return err
	}
	if g.journal.write("deployment-apis-intent", target) != nil || !p.current(ctx) {
		return errDeploymentServices
	}
	p.stage = "deployment API single dispatch"
	var raw []byte
	if c.googleIdentity != nil {
		raw, err = c.googleIdentity.enableServices(ctx, target)
	} else {
		raw, err = c.boundary.enableServices(ctx, p.owner.store.runtime, target)
	}
	if recordErr := g.journal.write("deployment-apis-result", struct {
		Response  json.RawMessage
		Succeeded bool
	}{json.RawMessage(validJSONOrNull(raw)), err == nil}); recordErr != nil || err != nil {
		return errDeploymentServices
	}
	var operation struct {
		Name  string          `json:"name"`
		Done  bool            `json:"done"`
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(raw, &operation) != nil || operation.Error != nil {
		return errDeploymentServices
	}
	if operation.Done {
		return nil
	}
	if !serviceOperationPattern.MatchString(operation.Name) {
		return errDeploymentServices
	}
	p.stage = "deployment API operation"
	opTarget := serviceUsageReadTarget{Account: scope.Account, Project: scope.Project, ProjectNumber: common.projectNumber, Operation: operation.Name}
	deadline := c.clock().UTC().Add(serviceUsageWait)
	for {
		out, err := read(opTarget)
		if err != nil {
			return err
		}
		done, failed, err := parseServiceOperation(out, opTarget)
		if err != nil || failed {
			return errDeploymentServices
		}
		if done {
			return nil
		}
		if !c.clock().UTC().Add(serviceUsagePollInterval).Before(deadline) {
			return errDeploymentServices
		}
		if err := waitMonitoring(ctx, serviceUsagePollInterval); err != nil {
			return errDeploymentServices
		}
	}
}
