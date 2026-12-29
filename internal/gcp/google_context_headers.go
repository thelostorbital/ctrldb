// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"

	"github.com/googleapis/gax-go/v2/callctx"
	"google.golang.org/grpc/metadata"
)

// Callers select identity, quota, request scope and preconditions through typed
// targets, never arbitrary provider headers. GAX and generated API clients can
// copy context headers verbatim, including lowercase duplicate Authorization
// keys which http.Header.Get does not detect. Reject this alternate input before
// credentials or I/O; ordinary context values, deadlines and incoming metadata
// do not grant an outbound header capability.
func validGoogleRequestContext(ctx context.Context) bool {
	if ctx == nil || ctx.Err() != nil || len(callctx.HeadersFromContext(ctx)) != 0 {
		return false
	}
	headers, _ := metadata.FromOutgoingContext(ctx)
	return len(headers) == 0
}
