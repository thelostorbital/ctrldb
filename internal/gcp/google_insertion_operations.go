// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import "context"

const googleInsertionOperationsProjection = "items(id,name,selfLink,targetId,targetLink,operationType,status,user,insertTime,endTime,error),nextPageToken,warning(code)"

func googleInsertionOperationsFilter(id string) string {
	// Preserve SDK numeric equality and word-boundary operationType matching.
	return `(targetId eq ` + id + `)(operationType eq ".*\binsert\b.*")`
}

func googleCreationOperationField(key string, insertion bool) bool {
	if key == "id" || key == "status" {
		return true
	}
	if !insertion {
		return false
	}
	switch key {
	case "name", "selfLink", "targetId", "targetLink", "operationType", "user", "insertTime", "endTime", "error":
		return true
	default:
		return false
	}
}

func (r *googleIdentityReader) insertionOperations(ctx context.Context, target googleIdentityTarget, scope googleOperationScope, resource, id string) ([]byte, error) {
	if !validNetworkID(id) {
		return nil, googleTargetPendingOperationsFailure()
	}
	return r.targetOperationInventory(ctx, target, scope, resource, id, "")
}

func (r *googleIdentityReader) originalInsertionOperations(ctx context.Context, target googleIdentityTarget, scope googleOperationScope, resource, operationID string) ([]byte, error) {
	if !validNetworkID(operationID) {
		return nil, googleTargetPendingOperationsFailure()
	}
	return r.targetOperationInventory(ctx, target, scope, resource, "", operationID)
}
