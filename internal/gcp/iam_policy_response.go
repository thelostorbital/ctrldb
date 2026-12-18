// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import "encoding/json"

// Project SetIamPolicy returns the full policy even when the update mask only
// changes bindings, etag and version. Validate its optional audit configuration
// separately, then compare the same allow-policy projection as get-iam-policy.
// The caller retains the original response; this projection is not a write body
// or evidence that audit logging is enabled. Unknown fields remain errors.
func iamParseProjectPolicyResponse(data []byte) (iamPolicy, error) {
	var fields map[string]json.RawMessage
	if decodeNetworkProviderJSON(data, &fields) != nil || fields == nil {
		return iamPolicy{}, errIAMParse
	}
	for key := range fields {
		switch key {
		case "bindings", "etag", "version", "auditConfigs":
		default:
			return iamPolicy{}, errIAMParse
		}
	}
	if audit, present := fields["auditConfigs"]; present {
		raw, err := json.Marshal(map[string]json.RawMessage{"etag": fields["etag"], "auditConfigs": audit})
		if err != nil {
			return iamPolicy{}, errIAMParse
		}
		if _, err := parseBackupAuditPolicy(raw); err != nil {
			return iamPolicy{}, errIAMParse
		}
		delete(fields, "auditConfigs")
	}
	projection, err := json.Marshal(fields)
	if err != nil {
		return iamPolicy{}, errIAMParse
	}
	return iamParsePolicy(projection)
}
