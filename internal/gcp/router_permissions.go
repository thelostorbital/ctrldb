// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	_ "embed"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

//go:embed router_permissions.py
var sdkRouterPermissionsProgram string

// The caller must bind these identities to the reviewed insertion, prove the
// future router absent, and bracket permissions with original numeric parent
// observations. This input is neither approval nor creation custody.
type routerPermissionsTarget struct {
	Account   string `json:"account"`
	Project   string `json:"project"`
	Region    string `json:"region"`
	Name      string `json:"name"`
	NetworkID string `json:"networkId"`
}

func (t routerPermissionsTarget) valid() bool {
	return accountPattern.MatchString(t.Account) && runProjectPattern.MatchString(t.Project) && networkRegionPattern.MatchString(t.Region) && networkNamePattern.MatchString(t.Name) && validNetworkID(t.NetworkID)
}

type routerPermissionsWire struct {
	Create diskLabelIAMWire `json:"create"`
	Parent diskLabelIAMWire `json:"parent"`
}

func (w routerPermissionsWire) granted() bool {
	return w.Create.Decision.granted() && w.Parent.Decision.granted()
}

func parseRouterPermissions(raw []byte, target routerPermissionsTarget) (routerPermissionsWire, error) {
	fail := func() (routerPermissionsWire, error) {
		return routerPermissionsWire{}, projectIAMError(ReadFailureSchema)
	}
	var wire routerPermissionsWire
	if !target.valid() || decodeProviderJSON(raw, &wire, false) != nil || !backupAuditExactJSON(raw, "create parent conditionContext resource name service type decision accessTuple principal fullResourceName permission overall allow deny boundary") {
		return fail()
	}
	parent := "projects/" + target.Project + "/global/networks/" + target.NetworkID
	for _, item := range []struct {
		wire                                 diskLabelIAMWire
		name, resourceType, full, permission string
	}{
		{wire.Create, "projects/" + target.Project + "/regions/" + target.Region + "/routers/" + target.Name, "compute.routers", "//cloudresourcemanager.googleapis.com/projects/" + target.Project, "compute.routers.create"},
		{wire.Parent, parent, "compute.networks", "//compute.googleapis.com/" + parent, "compute.networks.updatePolicy"},
	} {
		resource := item.wire.Context.Resource
		if resource.Name != item.name || resource.Service != "compute" || resource.Type != item.resourceType {
			return fail()
		}
		decision, err := json.Marshal(item.wire.Decision)
		if err != nil {
			return fail()
		}
		if _, err := parseIAMDecision(decision, target.Account, item.full, item.permission); err != nil {
			return fail()
		}
	}
	return wire, nil
}

// Two complete reads must agree, including negative/unknown decisions. A
// project-only grant never substitutes for the parent's exact numeric context.
// Caller still owns router absence, parent identity/custody, profile and approval.
func (c *ReadClient) readRouterPermissions(ctx context.Context, common commandContext, target routerPermissionsTarget, until time.Time) (routerPermissionsWire, error) {
	fail := func() (routerPermissionsWire, error) {
		return routerPermissionsWire{}, projectIAMError(ReadFailureInvalid)
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !target.valid() || common.account != target.Account || common.project != target.Project || common.region != target.Region {
		return fail()
	}
	started := c.clock().UTC()
	if started.IsZero() || !started.Before(until) || until.After(started.Add(c.evidenceTTL)) {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	request := runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: c.commandTimeout, StdoutLimitBytes: readStdoutLimit, StderrLimitBytes: readStderrLimit}
	var runtime sdkRuntime
	if c.googleIdentity == nil {
		var err error
		runtime, err = c.sdkRuntime(ctx)
		if err != nil {
			return routerPermissionsWire{}, projectIAMError(ReadFailureProcess)
		}
	}
	previous := started
	fresh := func() bool {
		now := c.clock().UTC()
		if ctx.Err() != nil || now.Before(previous) || !now.Before(until) {
			return false
		}
		previous = now
		return true
	}
	var result routerPermissionsWire
	for i := 0; i < 2; i++ {
		if !fresh() {
			return fail()
		}
		var raw runner.Result
		var err error
		if c.googleIdentity != nil {
			bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
			raw.Stdout, err = c.googleIdentity.routerPermissions(bounded, target, common.projectNumber)
			if bounded.Err() != nil || len(raw.Stdout) > readStdoutLimit {
				err = projectIAMError(ReadFailureProcess)
			}
			cancel()
		} else {
			raw, err = c.boundary.runSDKRouterPermissions(ctx, request, runtime, target)
		}
		if err != nil || raw.Stderr.String() != "" {
			return routerPermissionsWire{}, projectIAMError(ReadFailureProcess)
		}
		if !fresh() {
			return fail()
		}
		got, err := parseRouterPermissions(raw.Stdout, target)
		if err != nil {
			return routerPermissionsWire{}, err
		}
		if i > 0 && got != result {
			return fail()
		}
		result = got
	}
	final, _, err := c.readIdentity(ctx, common)
	if err != nil || final != common || !fresh() {
		return fail()
	}
	return result, nil
}
