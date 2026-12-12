// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostdocker

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
)

// CreateJob keeps the durable job lifecycle behind this gateway's fixed request
// restrictions and live guard. It opens no socket and exposes no backend client.
// The caller must supply the claim-bound creation/start/completion authority.
func (g *JobGateway) CreateJob(ctx context.Context, job Job, authority CreationAuthority) (CreatedJob, error) {
	if g == nil || g.state == nil || g.state.backend == nil || g.state.beforeForward == nil {
		return CreatedJob{}, errEngine
	}
	approved := g.state.jobs[job.name]
	if approved == nil || approved.job.digest != job.digest {
		return CreatedJob{}, errEngine
	}
	// Each lifecycle keeps its own frontend request gate. The gateway serializes
	// all frontends against one original backend, including copied job handles.
	c := &Client{gate: make(chan struct{}, 1), done: make(chan struct{}), closeOnce: new(sync.Once), gatewayBound: new(atomic.Bool), daemonID: g.state.backend.daemonID, peer: g.state.backend.peer, gateway: g}
	c.gatewayBound.Store(true)
	c.http = &http.Client{Transport: gatewayTransport{g}, Timeout: verificationTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return errEngine }}
	return CreateJob(ctx, c, job, authority)
}

type gatewayTransport struct{ gateway *JobGateway }

func (t gatewayTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request == nil || request.URL == nil || request.URL.Scheme != "http" || request.URL.Host != "docker" || request.URL.User != nil || request.URL.Opaque != "" || request.Context().Err() != nil {
		return nil, errEngine
	}
	// A transport receives absolute URLs; an HTTP handler receives origin form.
	// Preserve raw path/query fields so the gateway still rejects ambiguity.
	local := request.Clone(request.Context())
	local.URL = &url.URL{Path: request.URL.Path, RawPath: request.URL.RawPath, RawQuery: request.URL.RawQuery, ForceQuery: request.URL.ForceQuery, Fragment: request.URL.Fragment}
	local.RequestURI = local.URL.RequestURI()
	if local.Body == nil {
		local.Body = http.NoBody
	}
	defer func() { _ = local.Body.Close() }()
	response := &gatewayResponse{header: make(http.Header)}
	t.gateway.ServeHTTP(response, local)
	if response.overflow || request.Context().Err() != nil {
		return nil, errEngine
	}
	status := response.status
	if status == 0 {
		status = http.StatusOK
	}
	return &http.Response{StatusCode: status, Header: response.header.Clone(), Body: io.NopCloser(bytes.NewReader(response.body.Bytes())), ContentLength: int64(response.body.Len()), Request: request}, nil
}

type gatewayResponse struct {
	header   http.Header
	status   int
	body     bytes.Buffer
	overflow bool
}

func (w *gatewayResponse) Header() http.Header { return w.header }
func (w *gatewayResponse) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}
func (w *gatewayResponse) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if len(data) > responseLimit-w.body.Len() {
		w.overflow = true
		return 0, errEngine
	}
	return w.body.Write(data)
}
