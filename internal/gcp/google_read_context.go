// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"net/http"
)

// The pinned Service Usage and Compute list clients create requests without attaching their
// method context. Bind the operation here, outside authentication, while also
// retaining the HTTP client's own request deadline. This is required for both
// token refresh and page fetches to stop when the caller cancels.
// The underlying adapters must consume and replace the network response body
// before returning: this wrapper releases the merged context at RoundTrip return.
type googleReadContextHTTP struct {
	ctx  context.Context
	base http.RoundTripper
}

func (t googleReadContextHTTP) RoundTrip(request *http.Request) (*http.Response, error) {
	if t.ctx.Err() != nil {
		return nil, t.ctx.Err()
	}
	merged, cancel := context.WithCancel(request.Context())
	stop := context.AfterFunc(t.ctx, cancel)
	defer stop()
	defer cancel()
	return t.base.RoundTrip(request.Clone(merged))
}
