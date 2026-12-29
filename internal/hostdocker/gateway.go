// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostdocker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// JobGateway exposes only the requests needed by a fixed set of initialization
// jobs. In particular, it never forwards rename, exec, build, plugin, prune,
// upgrade, gRPC, or general container creation requests. Docker falls back from
// a missing ID to a name; preventing ID-shaped names is therefore necessary
// even when every caller supplies a full container ID.
//
// This is a transport restriction, NOT an ownership or cleanup capability.
// Before serving it, the host executor must establish exclusive access to the
// backend daemon (including its Unix socket, TCP listeners and service control).
// A second direct Docker writer defeats this invariant. No current installer
// establishes that isolation; live mutation must remain disabled until it does.
// The durable creation/start/completion authorities remain mandatory upstream.
type JobGateway struct {
	state *gatewayState
}

type gatewayState struct {
	backend       *Client
	gate          chan struct{}
	jobs          map[string]*gatewayJob
	baseline      map[string]bool
	ids           map[string]*gatewayJob
	failed        bool
	pbmAttempted  bool
	beforeForward func(context.Context) error
}

type gatewayJob struct {
	job                     Job
	createTried, startTried bool
	removed                 bool
}

var containerName = regexp.MustCompile(`^/[A-Za-z0-9][A-Za-z0-9_.-]{0,255}$`)

const containerSummaryKeys = "Id Names Image ImageID ImageManifestDescriptor Command Created Ports SizeRw SizeRootFs Labels State Status HostConfig NetworkSettings Mounts Health"

// NewJobGateway performs read-only namespace discovery before accepting any
// request. Jobs must be compiled, fresh and distinct. This does not discover or
// adopt a previous job, nor grant access to any baseline container by ID.
func NewJobGateway(ctx context.Context, socket string, expectedPID uint32, jobs []Job) (*JobGateway, error) {
	return newJobGateway(ctx, socket, jobs, func(ctx context.Context, socket string) (*Client, error) { return Open(ctx, socket, expectedPID) })
}

// BindJobs binds one fixed-job gateway to this already authenticated connection.
// No socket is opened and discovery is not repeated. Invalid job input does not
// consume the binding; after namespace discovery starts, failure closes the
// connection and cannot be retried. The host owner must keep the client private
// and revalidate its claim/process/socket observations before serving requests.
func (c *Client) BindJobs(ctx context.Context, jobs []Job) (*JobGateway, error) {
	if c == nil {
		return nil, errEngine
	}
	return newJobGateway(ctx, "", jobs, func(context.Context, string) (*Client, error) { return c, nil })
}

// BindJobsGuarded adds a live host-ownership/isolation check before binding and
// immediately before each forwarded request. The guard supplements the durable
// creation/start/completion authorities; it cannot replace those authorities.
// Once bound, guard failure permanently closes this gateway's backend.
func (c *Client) BindJobsGuarded(ctx context.Context, jobs []Job, guard func(context.Context) error) (*JobGateway, error) {
	if ctx == nil || guard == nil || ctx.Err() != nil || guard(ctx) != nil {
		return nil, errEngine
	}
	g, err := c.BindJobs(ctx, jobs)
	if err != nil {
		return nil, err
	}
	g.state.beforeForward = guard
	if !g.checkForward(ctx) {
		return nil, errEngine
	}
	return g, nil
}

// Caller holds the gateway gate, or has not yet published the new gateway.
func (g *JobGateway) checkForward(ctx context.Context) bool {
	if ctx.Err() != nil || (g.state.beforeForward != nil && g.state.beforeForward(ctx) != nil) || ctx.Err() != nil {
		g.state.failed = true
		g.state.backend.Close()
		return false
	}
	return true
}

func newJobGateway(ctx context.Context, socket string, jobs []Job, openBackend func(context.Context, string) (*Client, error)) (*JobGateway, error) {
	if ctx == nil || openBackend == nil || len(jobs) == 0 || len(jobs) > 3 {
		return nil, errors.New("invalid fixed job gateway")
	}
	g := &JobGateway{state: &gatewayState{gate: make(chan struct{}, 1), jobs: make(map[string]*gatewayJob), ids: make(map[string]*gatewayJob), baseline: make(map[string]bool)}}
	for _, job := range jobs {
		if job.digest == "" || len(job.body) == 0 || !time.Now().Before(job.request.ExpiresAt) ||
			!containerName.MatchString("/"+job.name) || fullID.MatchString(job.name) || g.state.jobs[job.name] != nil {
			return nil, errors.New("invalid fixed job gateway approval")
		}
		g.state.jobs[job.name] = &gatewayJob{job: job}
	}
	backend, err := openBackend(ctx, socket)
	if err != nil || backend == nil || backend.gatewayBound == nil || !backend.gatewayBound.CompareAndSwap(false, true) {
		return nil, errEngine
	}
	g.state.backend = backend
	data, err := backend.get(ctx, api+"/containers/json?all=true")
	if err != nil || verifyNamespace(data, g.state.jobs, g.state.baseline) != nil {
		backend.Close()
		return nil, errors.New("docker namespace is not verified for fixed jobs")
	}
	return g, nil
}

// Close closes only the private backend connection; it neither stops jobs nor
// clears their durable claims. Copies share the same connection and fence.
func (g *JobGateway) Close() {
	if g != nil && g.state != nil {
		g.state.backend.Close()
	}
}

func verifyNamespace(data []byte, jobs map[string]*gatewayJob, baseline map[string]bool) error {
	// Reuse the bounded duplicate-key/depth validator for the complete array,
	// including fields that do not participate in namespace decisions.
	wrapped := append([]byte(`{"items":`), data...)
	wrapped = append(wrapped, '}')
	obj, err := object(wrapped, "items")
	var entries []json.RawMessage
	if err != nil || field(obj, "items", &entries) != nil || len(entries) > 4096 {
		return errEngine
	}
	ids, names := map[string]bool{}, map[string]bool{}
	for _, entry := range entries {
		obj, err := object(entry, containerSummaryKeys)
		var id string
		var listed []string
		if err != nil || field(obj, "Id", &id) != nil || !fullID.MatchString(id) || ids[id] ||
			field(obj, "Names", &listed) != nil || len(listed) == 0 {
			return errEngine
		}
		ids[id] = true
		baseline[id] = true
		for _, name := range listed {
			if !containerName.MatchString(name) || fullID.MatchString(strings.TrimPrefix(name, "/")) || names[name] || jobs[strings.TrimPrefix(name, "/")] != nil {
				return errEngine
			}
			names[name] = true
		}
	}
	return nil
}

// ServeHTTP does not stream or forward caller headers. The host service must
// use a private listener with bounded header/body read and write deadlines.
// Requests are serialized through response validation; no transparent retries
// or reconnects occur. Any uncertain backend outcome fences the whole gateway.
func (g *JobGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if g == nil || g.state == nil || g.state.backend == nil || r == nil || r.Body == nil {
		gatewayFailure(w, http.StatusForbidden)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), verificationTimeout)
	defer cancel()
	select {
	case g.state.gate <- struct{}{}:
		defer func() { <-g.state.gate }()
	case <-ctx.Done():
		gatewayFailure(w, http.StatusRequestTimeout)
		return
	}
	if g.state.failed || r.URL == nil || r.URL.IsAbs() || r.URL.Host != "" || r.URL.User != nil || r.URL.Opaque != "" || r.URL.RawPath != "" ||
		r.URL.Fragment != "" || r.URL.ForceQuery || r.ProtoMajor != 1 ||
		len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 ||
		r.Header.Get("Upgrade") != "" || r.Header.Get("Connection") != "" ||
		r.Header.Get("Content-Encoding") != "" || r.Header.Get("Expect") != "" {
		gatewayFailure(w, http.StatusForbidden)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, responseLimit+1))
	defer clear(body)
	if err != nil || len(body) > responseLimit || ctx.Err() != nil {
		gatewayFailure(w, http.StatusBadRequest)
		return
	}
	path := r.URL.RequestURI()
	if r.Method == http.MethodPost && r.URL.Path == api+"/containers/create" {
		g.create(ctx, w, r, body)
		return
	}
	if len(body) != 0 {
		gatewayFailure(w, http.StatusForbidden)
		return
	}
	status, binary := http.StatusOK, false
	if r.Method == http.MethodGet && (path == "/version" || path == api+"/info") {
		// Read-only discovery for the upstream pinned client.
	} else {
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, api+"/containers/"), "/")
		if !strings.HasPrefix(r.URL.Path, api+"/containers/") || len(parts) != 2 || !fullID.MatchString(parts[0]) || g.state.ids[parts[0]] == nil {
			gatewayFailure(w, http.StatusForbidden)
			return
		}
		job := g.state.ids[parts[0]]
		switch {
		case r.Method == http.MethodGet && parts[1] == "json" && r.URL.RawQuery == "":
		case r.Method == http.MethodGet && parts[1] == "logs" && r.URL.RawQuery == "follow=false&stderr=true&stdout=true&tail=all&timestamps=false":
			binary = true
		case r.Method == http.MethodPost && parts[1] == "start" && r.URL.RawQuery == "" && !job.startTried && time.Now().Before(job.job.request.ExpiresAt):
			job.startTried = true
			var stop context.CancelFunc
			ctx, stop = context.WithDeadline(ctx, job.job.request.ExpiresAt)
			defer stop()
			status = http.StatusNoContent
		default:
			gatewayFailure(w, http.StatusForbidden)
			return
		}
	}
	limit := responseLimit
	if binary {
		limit = logResponseLimit
	}
	if !g.checkForward(ctx) {
		gatewayFailure(w, http.StatusForbidden)
		return
	}
	data, err := g.state.backend.exchangeResponse(ctx, r.Method, path, nil, status, nil, binary, limit)
	defer clear(data)
	if errors.Is(err, ErrAbsent) {
		gatewayFailure(w, http.StatusNotFound)
		return
	}
	if err != nil {
		g.state.failed = true
		gatewayFailure(w, http.StatusBadGateway)
		return
	}
	if binary {
		w.Header().Set("Content-Type", "application/vnd.docker.multiplexed-stream")
	}
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func (g *JobGateway) create(ctx context.Context, w http.ResponseWriter, r *http.Request, body []byte) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	job := g.state.jobs[query.Get("name")]
	if err != nil || job == nil || job.createTried || !time.Now().Before(job.job.request.ExpiresAt) ||
		r.Header.Get("Content-Type") != "application/json" || !bytes.Equal(body, job.job.body) ||
		r.URL.RawQuery != (url.Values{"name": {job.job.name}, "platform": {"linux/amd64"}}).Encode() {
		gatewayFailure(w, http.StatusForbidden)
		return
	}
	if !g.checkForward(ctx) {
		gatewayFailure(w, http.StatusForbidden)
		return
	}
	job.createTried = true
	ctx, cancel := context.WithDeadline(ctx, job.job.request.ExpiresAt)
	defer cancel()
	data, err := g.state.backend.exchange(ctx, http.MethodPost, r.URL.RequestURI(), body, http.StatusCreated, nil)
	if err != nil {
		g.state.failed = true
		gatewayFailure(w, http.StatusBadGateway)
		return
	}
	obj, decodeErr := object(data, "Id Warnings")
	var id string
	var warnings []string
	if decodeErr != nil || field(obj, "Id", &id) != nil || !fullID.MatchString(id) || g.state.ids[id] != nil || g.state.baseline[id] || field(obj, "Warnings", &warnings) != nil || len(warnings) != 0 {
		g.state.failed = true
	} else {
		g.state.ids[id] = job
	}
	// Forward the bounded original 201 even if it cannot authorize more work:
	// the durable caller must preserve any authoritative returned ID for inquiry.
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(data)
}

func gatewayFailure(w http.ResponseWriter, status int) {
	w.WriteHeader(status)
	_, _ = io.WriteString(w, `{"message":"fixed job gateway refused request; preserve operation evidence"}`)
}
