// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import "encoding/json"

// These three topology lists have closed envelopes, rows and nested records.
// Call only after the matching typed decoder; it still owns value, duplicate,
// shape and null validation. In particular, null deprecation remains valid.
func googleTopologyExactKeys(fields map[string]json.RawMessage) bool {
	for key := range fields {
		if key != "items" && key != "nextPageToken" && key != "warning" {
			return false
		}
	}
	if !googleTopologyNestedKey(fields["warning"], "code") {
		return false
	}
	if len(fields["items"]) == 0 {
		return true
	}
	var rows []map[string]json.RawMessage
	if json.Unmarshal(fields["items"], &rows) != nil {
		return false
	}
	for _, row := range rows {
		for key := range row {
			switch key {
			case "name", "status", "selfLink", "region", "zone", "guestCpus", "memoryMb", "isSharedCpu", "deprecated":
			default:
				return false
			}
		}
		if !googleTopologyNestedKey(row["deprecated"], "state") {
			return false
		}
	}
	return true
}

func googleTopologyNestedKey(raw json.RawMessage, allowed string) bool {
	if len(raw) == 0 {
		return true
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return false
	}
	for key := range fields {
		if key != allowed {
			return false
		}
	}
	return true
}
