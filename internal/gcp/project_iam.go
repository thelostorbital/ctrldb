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

//go:embed project_iam.py
var sdkProjectIAMProgram string

// ProjectIAMRequest checks the selected account on the project itself. It does
// not assert equivalent access to any existing or future child resource.
type ProjectIAMRequest struct {
	Account    string `json:"account"`
	Project    string `json:"project"`
	Permission string `json:"permission"`
}

func (r ProjectIAMRequest) valid() bool {
	return accountPattern.MatchString(r.Account) && runProjectPattern.MatchString(r.Project) && iamPermissionPattern.MatchString(r.Permission)
}

type projectIAMDecision struct {
	Tuple struct {
		Principal  string `json:"principal"`
		Resource   string `json:"fullResourceName"`
		Permission string `json:"permission"`
	} `json:"accessTuple"`
	Overall  string `json:"overall"`
	Allow    string `json:"allow"`
	Deny     string `json:"deny"`
	Boundary string `json:"boundary"`
}

func (d projectIAMDecision) granted() bool {
	return d.Overall == "CAN_ACCESS" && d.Allow == "ALLOW_ACCESS_STATE_GRANTED" && d.Deny == "DENY_ACCESS_STATE_NOT_DENIED" && (d.Boundary == "PAB_ACCESS_STATE_ALLOWED" || d.Boundary == "PAB_ACCESS_STATE_NOT_ENFORCED")
}
func parseProjectIAM(raw []byte, r ProjectIAMRequest) (projectIAMDecision, error) {
	if !r.valid() {
		return projectIAMDecision{}, projectIAMError(ReadFailureSchema)
	}
	return parseIAMDecision(raw, r.Account, "//cloudresourcemanager.googleapis.com/projects/"+r.Project, r.Permission)
}

// parseIAMDecision requires the authoritative tuple and consistent allow, deny,
// and principal access boundary decisions. Callers validate the target profile.
func parseIAMDecision(raw []byte, principal, resource, permission string) (projectIAMDecision, error) {
	var d projectIAMDecision
	fail := func() (projectIAMDecision, error) { return projectIAMDecision{}, projectIAMError(ReadFailureSchema) }
	if decodeProviderJSON(raw, &d, false) != nil || !backupAuditExactJSON(raw, "accessTuple principal fullResourceName permission overall allow deny boundary") || d.Tuple.Principal != principal || d.Tuple.Resource != resource || d.Tuple.Permission != permission {
		return fail()
	}
	switch d.Allow {
	case "ALLOW_ACCESS_STATE_GRANTED", "ALLOW_ACCESS_STATE_NOT_GRANTED", "ALLOW_ACCESS_STATE_UNKNOWN_INFO", "ALLOW_ACCESS_STATE_UNKNOWN_CONDITIONAL":
	default:
		return fail()
	}
	switch d.Deny {
	case "DENY_ACCESS_STATE_DENIED", "DENY_ACCESS_STATE_NOT_DENIED", "DENY_ACCESS_STATE_UNKNOWN_INFO", "DENY_ACCESS_STATE_UNKNOWN_CONDITIONAL":
	default:
		return fail()
	}
	switch d.Boundary {
	case "PAB_ACCESS_STATE_ALLOWED", "PAB_ACCESS_STATE_NOT_ALLOWED", "PAB_ACCESS_STATE_NOT_ENFORCED", "PAB_ACCESS_STATE_UNKNOWN_INFO":
	default:
		return fail()
	}
	denied := d.Allow == "ALLOW_ACCESS_STATE_NOT_GRANTED" || d.Deny == "DENY_ACCESS_STATE_DENIED" || d.Boundary == "PAB_ACCESS_STATE_NOT_ALLOWED"
	switch d.Overall {
	case "CAN_ACCESS":
		if !d.granted() {
			return fail()
		}
	case "CANNOT_ACCESS":
		if !denied {
			return fail()
		}
	case "UNKNOWN_INFO":
		if denied || (d.Allow != "ALLOW_ACCESS_STATE_UNKNOWN_INFO" && d.Deny != "DENY_ACCESS_STATE_UNKNOWN_INFO" && d.Boundary != "PAB_ACCESS_STATE_UNKNOWN_INFO") {
			return fail()
		}
	case "UNKNOWN_CONDITIONAL":
		if denied || (d.Allow != "ALLOW_ACCESS_STATE_UNKNOWN_CONDITIONAL" && d.Deny != "DENY_ACCESS_STATE_UNKNOWN_CONDITIONAL") {
			return fail()
		}
	default:
		return fail()
	}
	return d, nil
}

// ProjectIAMObservation includes allow, deny and principal access boundary
// evaluation. Unknown is observable but is never a grant. Even a project grant
// is neither child permission evidence nor mutation approval.
type ProjectIAMObservation struct {
	request                ProjectIAMRequest
	projectNumber          string
	decision               projectIAMDecision
	observedAt, validUntil time.Time
}

func (o ProjectIAMObservation) FreshFor(r ProjectIAMRequest, at time.Time) bool {
	return r.valid() && o.projectNumber != "" && o.request == r && !at.IsZero() && !at.Before(o.observedAt) && at.Before(o.validUntil)
}
func (o ProjectIAMObservation) GrantedFor(r ProjectIAMRequest, at time.Time) bool {
	return o.FreshFor(r, at) && o.decision.granted()
}
func (o ProjectIAMObservation) JSON() []byte {
	if o.projectNumber == "" {
		return nil
	}
	data, _ := json.Marshal(struct {
		Schema        string             `json:"schema"`
		Request       ProjectIAMRequest  `json:"request"`
		ProjectNumber string             `json:"projectNumber"`
		ObservedAt    time.Time          `json:"observedAt"`
		ValidUntil    time.Time          `json:"validUntil"`
		Decision      projectIAMDecision `json:"decision"`
	}{"ProjectIAMObservationV1", o.request, o.projectNumber, o.observedAt, o.validUntil, o.decision})
	return data
}

// ObserveProjectIAM evaluates the exact v3beta contract through the selected
// transport. The GA v3 response lacks PAB and is deliberately not a fallback.
// No condition attributes are fabricated.
func (c *ReadClient) ObserveProjectIAM(ctx context.Context, r ProjectIAMRequest) (ProjectIAMObservation, error) {
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !r.valid() {
		return ProjectIAMObservation{}, projectIAMError(ReadFailureInvalid)
	}
	started := c.clock().UTC()
	if started.IsZero() {
		return ProjectIAMObservation{}, projectIAMError(ReadFailureInvalid)
	}
	until := started.Add(c.evidenceTTL)
	ctx, cancel := context.WithTimeout(ctx, c.evidenceTTL)
	defer cancel()
	common, _, err := c.readIdentity(ctx, commandContext{account: r.Account, project: r.Project})
	if err != nil {
		return ProjectIAMObservation{}, err
	}
	request := runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: c.commandTimeout, StdoutLimitBytes: readStdoutLimit, StderrLimitBytes: readStderrLimit}
	runtime, err := c.sdkRuntime(ctx)
	if err != nil {
		return ProjectIAMObservation{}, projectIAMError(ReadFailureProcess)
	}
	var decision projectIAMDecision
	previous := started
	for i := 0; i < 2; i++ {
		at := c.clock().UTC()
		if ctx.Err() != nil || at.Before(previous) || !at.Before(until) {
			return ProjectIAMObservation{}, projectIAMError(ReadFailureInvalid)
		}
		previous = at
		var result runner.Result
		var err error
		if c.googleIdentity != nil {
			bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
			result.Stdout, err = c.googleIdentity.projectIAM(bounded, r, common.projectNumber)
			cancel()
		} else {
			result, err = c.boundary.runSDKProjectIAM(ctx, request, runtime, r)
		}
		if err != nil || result.Stderr.String() != "" {
			return ProjectIAMObservation{}, projectIAMError(ReadFailureProcess)
		}
		got, err := parseProjectIAM(result.Stdout, r)
		if err != nil {
			return ProjectIAMObservation{}, err
		}
		if i > 0 && got != decision {
			return ProjectIAMObservation{}, projectIAMError(ReadFailureIdentity)
		}
		decision = got
	}
	final, _, err := c.readIdentity(ctx, common)
	if err != nil {
		return ProjectIAMObservation{}, err
	}
	ended := c.clock().UTC()
	if ctx.Err() != nil || ended.Before(previous) || !ended.Before(until) || final != common {
		return ProjectIAMObservation{}, projectIAMError(ReadFailureIdentity)
	}
	return ProjectIAMObservation{r, common.projectNumber, decision, started, until}, nil
}
func projectIAMError(kind ReadFailureKind) error {
	return &ReadError{kind: kind, source: "project IAM including principal access boundaries"}
}
