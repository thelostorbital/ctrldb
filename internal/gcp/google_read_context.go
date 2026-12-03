// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"io"
	"net/http"
	"sync"
)

// The pinned Service Usage and Compute list clients create requests without attaching their
// method context. Bind the operation here, outside authentication, while also
// retaining the HTTP client's own request deadline. This is required for both
// token refresh and page fetches to stop when the caller cancels.
// The response body is read after RoundTrip returns, under the request's
// context, so the merged context is released only when the body is closed:
// releasing it at RoundTrip return aborts a body still in flight (live
// attempts 98 and 100: lock media reads failed after a 200 response).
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
	release := func() {
		stop()
		cancel()
	}
	response, err := t.base.RoundTrip(request.Clone(merged))
	if err != nil || response == nil || response.Body == nil {
		release()
		return response, err
	}
	response.Body = &releaseOnClose{ReadCloser: response.Body, release: release}
	return response, nil
}

// releaseOnClose releases the request context once, after the body closes.
type releaseOnClose struct {
	io.ReadCloser
	once    sync.Once
	release func()
}

func (b *releaseOnClose) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.release)
	return err
}
