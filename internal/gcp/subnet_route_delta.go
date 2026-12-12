// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// Route comparison is observation only. Baseline bytes must come from a fresh,
// independently read pre-dispatch inventory bracketed by the original numeric
// parent. Neither this parser nor a matching name/time proves creation custody.
func parseSubnetRouteBaseline(raw []byte, target sdkSubnetInsertTarget, before time.Time) ([]networkRouteWire, error) {
	if !target.valid() || before.IsZero() {
		return nil, errSubnetInsert
	}
	var body provisionedSubnetBody
	var routes []networkRouteWire
	if json.Unmarshal(target.Body, &body) != nil || decodeSubnetRouteInventory(raw, &routes) != nil || len(routes) < 1 || len(routes) > 2 {
		return nil, errSubnetInsert
	}
	wanted, err := netip.ParsePrefix(body.CIDR)
	if err != nil {
		return nil, errSubnetInsert
	}
	ids, names := map[string]bool{}, map[string]bool{}
	defaults := 0
	for _, r := range routes {
		if !validSubnetRouteIdentity(r, target.Project, body.Network) || ids[r.ID] || names[r.Name] || r.CreationTimestamp.After(before) {
			return nil, errSubnetInsert
		}
		ids[r.ID], names[r.Name] = true, true
		if r.Destination == "0.0.0.0/0" {
			if r.NextHopNetwork != "" || *r.Priority != 1000 || !computeSelfLinkMatches(r.Gateway, networkProvider(target.Project, "global", "gateways", "default-internet-gateway")) {
				return nil, errSubnetInsert
			}
			defaults++
		} else {
			prior, err := netip.ParsePrefix(r.Destination)
			if err != nil || !provisionedPrivateIPv4Prefix(r.Destination) || prior.Overlaps(wanted) || r.Gateway != "" || *r.Priority != 0 || !computeSelfLinkMatches(r.NextHopNetwork, body.Network) {
				return nil, errSubnetInsert
			}
		}
	}
	if defaults != 1 {
		return nil, errSubnetInsert
	}
	sort.Slice(routes, func(i, j int) bool { return routes[i].ID < routes[j].ID })
	return routes, nil
}
func validSubnetRouteIdentity(r networkRouteWire, project, network string) bool {
	return validNetworkID(r.ID) && networkNamePattern.MatchString(r.Name) && strings.HasPrefix(r.Name, "default-route-") && computeSelfLinkMatches(r.SelfLink, networkProvider(project, "global", "routes", r.Name)) && computeSelfLinkMatches(r.Network, network) && !r.CreationTimestamp.IsZero() && r.Priority != nil && len(r.Tags) == 0
}

// parseSubnetRouteDelta accepts exactly one added route while preserving every
// original route's ID and complete projected configuration. It supports the
// database subnet (one prior route) and restore subnet (two prior routes).
func parseSubnetRouteDelta(raw, baseline []byte, target sdkSubnetInsertTarget, dispatchedAt, completedAt time.Time) (NetworkRouteEvidence, error) {
	fail := func() (NetworkRouteEvidence, error) { return NetworkRouteEvidence{}, errSubnetInsert }
	prior, err := parseSubnetRouteBaseline(baseline, target, dispatchedAt)
	if err != nil || completedAt.IsZero() || completedAt.Before(dispatchedAt) {
		return fail()
	}
	var routes []networkRouteWire
	var body provisionedSubnetBody
	if decodeSubnetRouteInventory(raw, &routes) != nil || len(routes) != len(prior)+1 || json.Unmarshal(target.Body, &body) != nil {
		return fail()
	}
	byID := map[string]networkRouteWire{}
	for _, r := range prior {
		byID[r.ID] = r
	}
	seen, names := map[string]bool{}, map[string]bool{}
	var added *networkRouteWire
	for i := range routes {
		r := routes[i]
		if !validSubnetRouteIdentity(r, target.Project, body.Network) || seen[r.ID] || names[r.Name] {
			return fail()
		}
		seen[r.ID], names[r.Name] = true, true
		if old, ok := byID[r.ID]; ok {
			if !sameSubnetBaselineRoute(old, r) {
				return fail()
			}
		} else {
			if added != nil || r.Destination != body.CIDR || r.Gateway != "" || *r.Priority != 0 || !computeSelfLinkMatches(r.NextHopNetwork, body.Network) || r.CreationTimestamp.Before(dispatchedAt) || r.CreationTimestamp.After(completedAt) {
				return fail()
			}
			added = &routes[i]
		}
	}
	for id := range byID {
		if !seen[id] {
			return fail()
		}
	}
	if added == nil {
		return fail()
	}
	return NetworkRouteEvidence{IncarnationID: added.ID, Name: added.Name, ProviderID: networkProvider(target.Project, "global", "routes", added.Name), CreationTime: added.CreationTimestamp.UTC()}, nil
}

// The route projection permits null tags (the provider's empty collection), but
// not null scalars or case-insensitive aliases accepted by encoding/json.
func decodeSubnetRouteInventory(raw []byte, routes *[]networkRouteWire) error {
	if len(raw) > 128<<10 || decodeNetworkProviderJSON(raw, routes) != nil {
		return errSubnetInsert
	}
	var entries []map[string]json.RawMessage
	if json.Unmarshal(raw, &entries) != nil {
		return errSubnetInsert
	}
	for _, entry := range entries {
		for key, value := range entry {
			switch key {
			case "id", "name", "selfLink", "network", "creationTimestamp", "destRange", "nextHopGateway", "nextHopNetwork", "priority":
				if string(value) == "null" {
					return errSubnetInsert
				}
			case "tags":
			default:
				return errSubnetInsert
			}
		}
	}
	return nil
}
