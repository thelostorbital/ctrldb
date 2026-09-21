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

// PlannedDiskAbsence is a bounded observation, not a reservation or custody.
// A subsequent conflicting insert must fail; never adopt the conflicting disk.
type PlannedDiskAbsence struct {
	planHash, resourceID   string
	observedAt, validUntil time.Time
	document               []byte
}

func (p PlannedDiskAbsence) JSON() []byte { return bytes.Clone(p.document) }
func (p PlannedDiskAbsence) FreshFor(plan provision.Plan, id string, at time.Time) bool {
	review, err := plan.Review(at)
	return err == nil && review.Validity == "current" && len(p.document) > 0 && p.resourceID == id && p.planHash == review.DocumentSHA256 && !at.Before(p.observedAt) && at.Before(p.validUntil)
}

// ObservePlannedDiskAbsence reads the complete unfiltered project disk list
// twice through gcloud's automatic pagination. Only explicit empty/valid arrays
// establish absence; failures, malformed entries and collisions stop the gate.
func (c *ReadClient) ObservePlannedDiskAbsence(ctx context.Context, plan provision.Plan, id string) (PlannedDiskAbsence, error) {
	fail := func() (PlannedDiskAbsence, error) {
		return PlannedDiskAbsence{}, &ReadError{kind: ReadFailureIdentity, source: "planned disk absence"}
	}
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	started := c.clock().UTC()
	request, err := plan.DiskRequest(id, started)
	if err != nil {
		return fail()
	}
	review, err := plan.Review(started)
	if err != nil {
		return fail()
	}
	var body provisionedDiskBody
	if json.Unmarshal(request.Body, &body) != nil || !networkNamePattern.MatchString(body.Name) {
		return fail()
	}
	until := started.Add(c.evidenceTTL)
	if review.ExpiresAt.Before(until) {
		until = review.ExpiresAt
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	common, _, err := c.readIdentity(ctx, commandContext{account: review.Account, project: request.Project, zone: request.Zone})
	if err != nil {
		return PlannedDiskAbsence{}, err
	}
	previous := started
	for range 2 {
		raw, err := c.run(ctx, schemaDisks, globalArguments(common, "compute", "disks", "list", "--format=json(name,zone,region,selfLink)"))
		if err != nil {
			return PlannedDiskAbsence{}, err
		}
		if !plannedDiskAbsent(raw, request.Project, request.Zone, body.Name) {
			return fail()
		}
		now := c.clock().UTC()
		if ctx.Err() != nil || now.Before(previous) || !now.Before(until) {
			return fail()
		}
		previous = now
	}
	document, err := json.Marshal(struct {
		Schema, PlanSHA256, ResourceID, Account, Project, Zone, Name string
		ObservedAt, ValidUntil                                       time.Time
	}{"PlannedDiskAbsenceV1", review.DocumentSHA256, id, review.Account, request.Project, request.Zone, body.Name, started, until})
	if err != nil {
		return fail()
	}
	return PlannedDiskAbsence{review.DocumentSHA256, id, started, until, document}, nil
}
func plannedDiskAbsent(raw []byte, project, zone, name string) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return false
	}
	var disks []namedEitherWire
	if decodeStrictJSON(raw, &disks) != nil {
		return false
	}
	seen := map[string]bool{}
	for _, disk := range disks {
		if !networkNamePattern.MatchString(disk.Name) || (disk.Zone == "") == (disk.Region == "") {
			return false
		}
		kind, location := "zones", disk.Zone
		if disk.Zone == "" {
			kind, location = "regions", disk.Region
		}
		normalized, ok := normalizeComputeLocation(location, project, kind)
		expected := "projects/" + project + "/" + kind + "/" + normalized + "/disks/" + disk.Name
		if !ok || !computeSelfLinkMatches(disk.SelfLink, expected) || seen[expected] {
			return false
		}
		seen[expected] = true
		if kind == "zones" && normalized == zone && disk.Name == name {
			return false
		}
	}
	return true
}
