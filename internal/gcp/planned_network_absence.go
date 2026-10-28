// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"time"
)

// PlannedNetworkAbsence is a bounded observation, not a reservation or custody.
// A subsequent conflicting insert must fail; never adopt the conflicting network.
type PlannedNetworkAbsence struct {
	planHash, projectNumber string
	observedAt, validUntil  time.Time
	document                []byte
}

func (p PlannedNetworkAbsence) JSON() []byte { return bytes.Clone(p.document) }
func (p PlannedNetworkAbsence) FreshFor(plan provision.Plan, at time.Time) bool {
	review, err := plan.Review(at)
	return err == nil && review.Validity == "current" && len(p.document) > 0 && p.planHash == review.DocumentSHA256 && p.projectNumber != "" && !at.Before(p.observedAt) && at.Before(p.validUntil)
}

// ObservePlannedNetworkAbsence reads the complete unfiltered project network list
// twice with complete pagination. Only explicit empty/valid arrays
// establish absence; failures, malformed entries and collisions stop the gate.
func (c *ReadClient) ObservePlannedNetworkAbsence(ctx context.Context, plan provision.Plan) (PlannedNetworkAbsence, error) {
	fail := func() (PlannedNetworkAbsence, error) {
		return PlannedNetworkAbsence{}, &ReadError{kind: ReadFailureIdentity, source: "planned network absence"}
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := c.clock().UTC()
	requests, err := plan.NetworkRequests(started)
	if err != nil {
		return fail()
	}
	var request provision.NetworkCreationRequest
	for _, candidate := range requests {
		if candidate.ResourceID == "network" {
			request = candidate
		}
	}
	review, err := plan.Review(started)
	if err != nil || request.Collection != "networks" || request.Project == "" || request.Region != "" {
		return fail()
	}
	var body struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(request.Body, &body) != nil || !networkNamePattern.MatchString(body.Name) {
		return fail()
	}
	until := started.Add(c.evidenceTTL)
	if review.ExpiresAt.Before(until) {
		until = review.ExpiresAt
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	// Each absence pass and the final identity check must observe fresh state.
	ctx = withFreshReads(ctx)
	common, _, err := c.readIdentity(ctx, commandContext{account: review.Account, project: request.Project})
	if err != nil {
		return PlannedNetworkAbsence{}, err
	}
	previous := started
	for range 2 {
		raw, err := c.googleNetworks(ctx, common)
		if err != nil {
			return PlannedNetworkAbsence{}, err
		}
		if !plannedNetworkAbsent(raw, request.Project, body.Name) {
			return fail()
		}
		now := c.clock().UTC()
		if ctx.Err() != nil || now.Before(previous) || !now.Before(until) {
			return fail()
		}
		previous = now
	}
	current, _, err := c.readIdentity(ctx, common)
	if err != nil {
		return PlannedNetworkAbsence{}, err
	}
	finished := c.clock().UTC()
	if current != common || ctx.Err() != nil || finished.Before(previous) || !finished.Before(until) {
		return fail()
	}
	document, err := json.Marshal(struct {
		Schema, PlanSHA256, Account, Project, ProjectNumber, Name string
		ObservedAt, ValidUntil                                    time.Time
	}{"PlannedNetworkAbsenceV1", review.DocumentSHA256, review.Account, request.Project, common.projectNumber, body.Name, started, until})
	if err != nil {
		return fail()
	}
	return PlannedNetworkAbsence{review.DocumentSHA256, common.projectNumber, started, until, document}, nil
}

func plannedNetworkAbsent(raw []byte, project, name string) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return false
	}
	var networks []namedGlobalWire
	if decodeStrictJSON(raw, &networks) != nil {
		return false
	}
	seen := map[string]bool{}
	for _, network := range networks {
		expected := "projects/" + project + "/global/networks/" + network.Name
		if !networkNamePattern.MatchString(network.Name) || !computeSelfLinkMatches(network.SelfLink, expected) || seen[expected] {
			return false
		}
		seen[expected] = true
		if network.Name == name {
			return false
		}
	}
	return true
}
