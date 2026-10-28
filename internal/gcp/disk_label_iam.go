// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	_ "embed"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/runner"
	"time"
)

//go:embed disk_label_iam.py
var sdkDiskLabelIAMProgram string

type diskLabelIAMTarget struct {
	Account string `json:"account"`
	Project string `json:"project"`
	Zone    string `json:"zone"`
	Name    string `json:"name"`
}

func (t diskLabelIAMTarget) valid() bool {
	return accountPattern.MatchString(t.Account) && runProjectPattern.MatchString(t.Project) && runZonePattern.MatchString(t.Zone) && networkNamePattern.MatchString(t.Name)
}

type diskLabelIAMWire struct {
	Context struct {
		Resource struct {
			Name    string `json:"name"`
			Service string `json:"service"`
			Type    string `json:"type"`
		} `json:"resource"`
	} `json:"conditionContext"`
	Decision projectIAMDecision `json:"decision"`
}

func parseDiskLabelIAM(raw []byte, target diskLabelIAMTarget) (diskLabelIAMWire, error) {
	fail := func() (diskLabelIAMWire, error) { return diskLabelIAMWire{}, projectIAMError(ReadFailureSchema) }
	var wire diskLabelIAMWire
	if !target.valid() || decodeProviderJSON(raw, &wire, false) != nil || !backupAuditExactJSON(raw, "conditionContext resource name service type decision accessTuple principal fullResourceName permission overall allow deny boundary") {
		return fail()
	}
	resource := wire.Context.Resource
	if resource.Name != "projects/"+target.Project+"/zones/"+target.Zone+"/disks/"+target.Name || resource.Service != "compute.googleapis.com" || resource.Type != iamResourceTypeDisk {
		return fail()
	}
	decision, err := json.Marshal(wire.Decision)
	if err != nil {
		return fail()
	}
	if _, err := parseProjectIAM(decision, ProjectIAMRequest{Account: target.Account, Project: target.Project, Permission: "compute.disks.setLabels"}); err != nil {
		return fail()
	}
	return wire, nil
}

// readDiskLabelIAM evaluates only the exact declared future-disk context under
// the parent project. Its caller owns the absence/insertion-profile proof; this
// helper is never a generic child-resource fallback or standalone authorization.
func (c *ReadClient) readDiskLabelIAM(ctx context.Context, common commandContext, target diskLabelIAMTarget, until time.Time) (diskLabelIAMWire, error) {
	fail := func() (diskLabelIAMWire, error) { return diskLabelIAMWire{}, projectIAMError(ReadFailureInvalid) }
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || !target.valid() || target.Account != common.account || target.Project != common.project || target.Zone != common.zone {
		return fail()
	}
	started := c.clock().UTC()
	if started.IsZero() || !started.Before(until) {
		return fail()
	}
	request := runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: c.commandTimeout, StdoutLimitBytes: readStdoutLimit, StderrLimitBytes: readStderrLimit}
	var runtime sdkRuntime
	if c.googleIdentity == nil {
		var err error
		runtime, err = c.sdkRuntime(ctx)
		if err != nil {
			return diskLabelIAMWire{}, projectIAMError(ReadFailureProcess)
		}
	}
	var result diskLabelIAMWire
	previous := started
	for i := 0; i < 2; i++ {
		now := c.clock().UTC()
		if ctx.Err() != nil || now.Before(previous) || !now.Before(until) {
			return fail()
		}
		previous = now
		var raw runner.Result
		var err error
		if c.googleIdentity != nil {
			bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
			raw.Stdout, err = c.googleIdentity.diskLabelIAM(bounded, target, common.projectNumber)
			if bounded.Err() != nil || len(raw.Stdout) > readStdoutLimit {
				err = projectIAMError(ReadFailureProcess)
			}
			cancel()
		} else {
			raw, err = c.boundary.runSDKDiskLabelIAM(ctx, request, runtime, target)
		}
		if err != nil || raw.Stderr.String() != "" {
			return diskLabelIAMWire{}, projectIAMError(ReadFailureProcess)
		}
		got, err := parseDiskLabelIAM(raw.Stdout, target)
		if err != nil {
			return diskLabelIAMWire{}, err
		}
		if i > 0 && got != result {
			return fail()
		}
		result = got
	}
	final, _, err := c.readIdentity(ctx, common)
	if err != nil {
		return diskLabelIAMWire{}, err
	}
	now := c.clock().UTC()
	if ctx.Err() != nil || now.Before(previous) || !now.Before(until) || final != common {
		return fail()
	}
	return result, nil
}
