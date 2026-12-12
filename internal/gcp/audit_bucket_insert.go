// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"errors"
)

var errAuditBucketInsert = errors.New("audit bucket insertion outcome unknown; preserve original intent and investigate before retrying")

// The initial audit insert is distinct from the later irreversible retention
// step. This private target admits only the reviewed versioned, UBLA/PAP profile
// with soft delete explicitly disabled and no retention or lifecycle fields.
// Approval, fresh permissions/absence, cleanup readiness and durable intent must
// be established by the production admission/controller before this transport.
type sdkAuditBucketInsertTarget struct {
	Account string          `json:"account"`
	Project string          `json:"project"`
	Body    json.RawMessage `json:"body"`
}

func (t sdkAuditBucketInsertTarget) valid() bool {
	return sdkControlBucketInsertTarget(t).validSoftDelete("0")
}
