// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"strings"
	"time"
)

// networkDeletionReadback preserves the original DONE operation and the full
// independently observed inventories. The caller must journal these bytes and
// separately prove creation custody, cleanup approval, and final release.
type networkDeletionReadback struct {
	operation        []byte
	networkInventory [2][]byte
	routeInventory   [2][]byte
	observedAt       time.Time
}

type networkAbsenceWire struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// observeOriginalNetworkDeletion never dispatches a mutation. It follows the
// direct returned DELETE operation, then makes two complete unfiltered reads of
// networks and routes under the same numeric project identity. An unfinished
// operation, replacement, retained route, malformed page, or identity drift
// keeps cleanup unverified. DONE evidence survives a later inventory failure.
func (c *ReadClient) observeOriginalNetworkDeletion(ctx context.Context, submission networkDeletionSubmission, projectNumber, networkName, routeID, routeName string, until time.Time, interval time.Duration) (networkDeletionReadback, error) {
	fail := func(partial networkDeletionReadback) (networkDeletionReadback, error) {
		return partial, &ReadError{kind: ReadFailureIdentity, source: "numeric network deletion readback"}
	}
	if c == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || !validNetworkID(projectNumber) || !networkNamePattern.MatchString(networkName) || !validNetworkID(routeID) || !networkNamePattern.MatchString(routeName) || !strings.HasPrefix(routeName, "default-route-") || interval <= 0 || interval > time.Second {
		return fail(networkDeletionReadback{})
	}
	completed, err := c.waitOriginalNetworkDeletionOperation(ctx, submission, projectNumber, until, interval)
	if err != nil {
		return fail(networkDeletionReadback{})
	}
	result := networkDeletionReadback{operation: bytes.Clone(completed)}
	previous := c.clock().UTC()
	for pass := range 2 {
		if ctx.Err() != nil || previous.Before(submission.receivedAt) || !previous.Before(until) {
			return fail(result)
		}
		common, _, err := c.readIdentity(ctx, commandContext{account: submission.target.Account, project: submission.target.Project})
		if err != nil || common.projectNumber != projectNumber {
			return fail(result)
		}
		for _, inventory := range []struct {
			id, name string
			into     *[2][]byte
			read     func() ([]byte, error)
		}{
			{submission.target.NetworkID, networkName, &result.networkInventory, func() ([]byte, error) {
				return c.run(ctx, "numeric network deletion network inventory", globalArguments(common, "compute", "networks", "list", "--format=json(id,name)"))
			}},
			{routeID, routeName, &result.routeInventory, func() ([]byte, error) { return c.readCompleteRouteInventory(ctx, common) }},
		} {
			raw, err := inventory.read()
			if err != nil || ctx.Err() != nil || !absentFromCompleteNetworkInventory(raw, inventory.id, inventory.name) {
				return fail(result)
			}
			inventory.into[pass] = bytes.Clone(raw)
		}
		now := c.clock().UTC()
		if now.Before(previous) || !now.Before(until) {
			return fail(result)
		}
		previous = now
		if pass == 0 {
			timer := time.NewTimer(interval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return fail(result)
			case <-timer.C:
			}
		}
	}
	result.observedAt = previous
	return result, nil
}

func absentFromCompleteNetworkInventory(raw []byte, originalID, originalName string) bool {
	var items []networkAbsenceWire
	if len(raw) == 0 || len(raw) > readStdoutLimit || decodeNetworkProviderJSON(raw, &items) != nil || items == nil || !validNetworkID(originalID) || !networkNamePattern.MatchString(originalName) {
		return false
	}
	ids, names := map[string]bool{}, map[string]bool{}
	for _, item := range items {
		if !validNetworkID(item.ID) || !networkNamePattern.MatchString(item.Name) || ids[item.ID] || names[item.Name] || item.ID == originalID || item.Name == originalName {
			return false
		}
		ids[item.ID], names[item.Name] = true, true
	}
	return true
}
