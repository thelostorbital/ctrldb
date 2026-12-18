// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostdocker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func gatewayFixture(t *testing.T, baseline, response string) (*JobGateway, Job, *atomic.Int32) {
	t.Helper()
	req, _ := jobFixture(t)
	now := time.Now().UTC().Truncate(time.Second)
	req.ExpiresAt = now.Add(time.Minute)
	job, err := RenderJob(req, now)
	if err != nil {
		t.Fatal(err)
	}
	mutations := &atomic.Int32{}
	path, _ := socketServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/version":
			_, _ = fmt.Fprint(w, versionResponse)
		case api + "/info":
			_, _ = fmt.Fprint(w, infoResponse)
		case api + "/containers/json":
			if r.Method != "GET" || r.URL.RawQuery != "all=true" {
				t.Error("incomplete baseline")
			}
			_, _ = fmt.Fprint(w, baseline)
		case api + "/containers/create":
			mutations.Add(1)
			if response == "disconnect" {
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				_ = conn.Close()
				return
			}
			if response == "failure" {
				w.WriteHeader(500)
				_, _ = fmt.Fprint(w, `{"message":"synthetic-sensitive-error"}`)
				return
			}
			w.WriteHeader(201)
			_, _ = fmt.Fprint(w, response)
		case api + "/containers/" + testID + "/json":
			_ = json.NewEncoder(w).Encode(createdInspection(t, job))
		case api + "/containers/" + testID + "/start":
			mutations.Add(1)
			w.WriteHeader(204)
		default:
			t.Errorf("forbidden request reached backend: %s %s", r.Method, r.URL.RequestURI())
			w.WriteHeader(500)
		}
	})
	gateway, err := newGatewayFixture(context.Background(), path, []Job{job})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gateway.Close)
	return gateway, job, mutations
}

func gatewayRequest(g *JobGateway, method, path string, body []byte) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, bytes.NewReader(body))
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	return w
}

func jobCreatePath(job Job) string {
	return api + "/containers/create?" + (url.Values{"name": {job.Name()}, "platform": {"linux/amd64"}}).Encode()
}

func TestGatewayComposesWithDurableClient(t *testing.T) {
	g, job, mutations := gatewayFixture(t, "[]", fmt.Sprintf(`{"Id":%q,"Warnings":[]}`, testID))
	path, _ := socketServer(t, g.ServeHTTP)
	client, err := openFixture(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	journal := &startJournal{creationJournal: &creationJournal{job: job}}
	created, err := CreateJob(context.Background(), client, job, journal)
	if err != nil {
		t.Fatal(err)
	}
	started, err := created.Start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if started.Receipt().ContainerID != testID || journal.started == nil || mutations.Load() != 2 {
		t.Fatal("gateway lost durable lifecycle ordering or identity")
	}
	if gatewayRequest(g, "POST", api+"/containers/"+testID+"/start", nil).Code != 403 || mutations.Load() != 2 {
		t.Fatal("gateway permitted a second start")
	}
}

func TestGatewayRejectsBypassBeforeBackend(t *testing.T) {
	g, job, mutations := gatewayFixture(t, "[]", fmt.Sprintf(`{"Id":%q,"Warnings":[]}`, testID))
	cases := []struct {
		name, method, path string
		body               []byte
		change             func(*http.Request)
	}{
		{name: "ID-shaped name", method: "POST", path: api + "/containers/create?name=" + testID + "&platform=linux%2Famd64", body: job.JSON()},
		{name: "renaming", method: "POST", path: api + "/containers/" + testID + "/rename?name=" + testID},
		{name: "gRPC", method: "POST", path: "/grpc"},
		{name: "versioned gRPC", method: "POST", path: api + "/grpc"},
		{name: "build", method: "POST", path: api + "/build"},
		{name: "exec", method: "POST", path: api + "/containers/" + testID + "/exec", body: []byte(`{}`)},
		{name: "delete", method: "DELETE", path: api + "/containers/" + testID},
		{name: "prune", method: "POST", path: api + "/containers/prune"},
		{name: "unknown ID", method: "POST", path: api + "/containers/" + testID + "/start"},
		{name: "altered body", method: "POST", path: jobCreatePath(job), body: bytes.Replace(job.JSON(), []byte(`"Privileged":false`), []byte(`"Privileged":true`), 1)},
		{name: "trailing JSON", method: "POST", path: jobCreatePath(job), body: append(job.JSON(), []byte(` {}`)...)},
		{name: "duplicate name", method: "POST", path: jobCreatePath(job) + "&name=" + testID, body: job.JSON()},
		{name: "extra query", method: "POST", path: jobCreatePath(job) + "&extra=true", body: job.JSON()},
		{name: "body on GET", method: "GET", path: "/version", body: []byte(`{}`)},
		{name: "upgrade", method: "GET", path: "/version", change: func(r *http.Request) { r.Header.Set("Upgrade", "h2c") }},
		{name: "connection", method: "GET", path: "/version", change: func(r *http.Request) { r.Header.Set("Connection", "upgrade") }},
		{name: "HTTP2", method: "GET", path: "/version", change: func(r *http.Request) { r.ProtoMajor = 2 }},
		{name: "encoded path", method: "GET", path: "/%76ersion"},
		{name: "absolute URL", method: "GET", path: "http://example.invalid/version"},
		{name: "transfer encoding", method: "GET", path: "/version", change: func(r *http.Request) { r.TransferEncoding = []string{"chunked"} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.path, bytes.NewReader(tc.body))
			if tc.body != nil {
				r.Header.Set("Content-Type", "application/json")
			}
			if tc.change != nil {
				tc.change(r)
			}
			w := httptest.NewRecorder()
			g.ServeHTTP(w, r)
			if w.Code != 403 {
				t.Fatalf("unsafe request accepted: %d", w.Code)
			}
		})
	}
	if mutations.Load() != 0 {
		t.Fatal("denied request mutated backend")
	}
}

func TestGatewayBaselineRejectsAliasesAndConflicts(t *testing.T) {
	g, job, _ := gatewayFixture(t, "[]", fmt.Sprintf(`{"Id":%q,"Warnings":[]}`, testID))
	entry := func(names string) string { return fmt.Sprintf(`[{"Id":%q,"Names":%s}]`, testID, names) }
	for _, bad := range []string{
		"null", `{}`, "[] {}", `[{"Id":"short","Names":["/normal"]}]`,
		entry(fmt.Sprintf(`[%q]`, "/"+testID)), entry(fmt.Sprintf(`[%q]`, "/"+job.Name())),
		entry(`["/normal","/normal"]`), entry(`["/parent/alias"]`), entry(`[]`),
		fmt.Sprintf(`[{"Id":%q,"Id":%q,"Names":["/normal"]}]`, testID, testID),
		fmt.Sprintf(`[{"Id":%q,"Names":["/normal"],"Unknown":true}]`, testID),
	} {
		if verifyNamespace([]byte(bad), g.state.jobs, make(map[string]bool)) == nil {
			t.Fatalf("accepted ambiguous namespace: %s", bad)
		}
	}
	if err := verifyNamespace([]byte(entry(`["/existing-database"]`)), g.state.jobs, make(map[string]bool)); err != nil {
		t.Fatal(err)
	}
}

func TestGatewayCopiesConsumeCreateOnce(t *testing.T) {
	g, job, mutations := gatewayFixture(t, "[]", fmt.Sprintf(`{"Id":%q,"Warnings":[]}`, testID))
	copy := *g
	var wg sync.WaitGroup
	var accepted atomic.Int32
	for _, candidate := range []*JobGateway{g, &copy} {
		wg.Add(1)
		go func(g *JobGateway) {
			defer wg.Done()
			if gatewayRequest(g, "POST", jobCreatePath(job), job.JSON()).Code == 201 {
				accepted.Add(1)
			}
		}(candidate)
	}
	wg.Wait()
	if accepted.Load() != 1 || mutations.Load() != 1 {
		t.Fatal("copied gateway dispatched twice")
	}
}

func TestGatewayPreservesKnownIDAndFencesMalformedCreation(t *testing.T) {
	for _, response := range []string{
		fmt.Sprintf(`{"Id":%q,"Warnings":["synthetic-private-warning"]}`, testID),
		fmt.Sprintf(`{"Id":%q}`, testID),
		fmt.Sprintf(`{"Id":%q,"Warnings":null}`, testID),
		`{"Id":"short","Warnings":[]}`,
	} {
		t.Run(response, func(t *testing.T) {
			g, job, mutations := gatewayFixture(t, "[]", response)
			copy := *g
			w := gatewayRequest(g, "POST", jobCreatePath(job), job.JSON())
			if w.Code != 201 || w.Body.String() != response {
				t.Fatal("lost creation evidence")
			}
			for _, candidate := range []*JobGateway{g, &copy} {
				w = gatewayRequest(candidate, "POST", api+"/containers/"+testID+"/start", nil)
				if w.Code != 403 || strings.Contains(w.Body.String(), "synthetic-private") {
					t.Fatal("failed gateway continued or leaked diagnostics")
				}
			}
			if mutations.Load() != 1 {
				t.Fatal("continued after ambiguous creation")
			}
		})
	}
}

// The fixture models Moby GetContainer: a missing ID can resolve by name.
// Only the gateway is available to the simulated competing writer. Direct
// backend access would invalidate this proof and must be prevented on the host.
func TestGatewayBlocksIDNameReplacementBetweenInspectAndStart(t *testing.T) {
	req, _ := jobFixture(t)
	now := time.Now().UTC().Truncate(time.Second)
	req.ExpiresAt = now.Add(time.Minute)
	job, err := RenderJob(req, now)
	if err != nil {
		t.Fatal(err)
	}
	var original, replacement atomic.Bool
	var startedReplacement atomic.Int32
	var g *JobGateway
	path, _ := socketServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/version":
			_, _ = fmt.Fprint(w, versionResponse)
		case api + "/info":
			_, _ = fmt.Fprint(w, infoResponse)
		case api + "/containers/json":
			_, _ = fmt.Fprint(w, "[]")
		case api + "/containers/create":
			if r.URL.Query().Get("name") == testID {
				replacement.Store(true)
			} else {
				original.Store(true)
			}
			w.WriteHeader(201)
			_, _ = fmt.Fprintf(w, `{"Id":%q,"Warnings":[]}`, testID)
		case api + "/containers/" + testID + "/json":
			// Return the original inspection, then make that ID disappear before start.
			_ = json.NewEncoder(w).Encode(createdInspection(t, job))
			original.Store(false)
		case api + "/containers/" + testID + "/start":
			if !original.Load() && replacement.Load() {
				startedReplacement.Add(1)
				w.WriteHeader(204)
				return
			}
			w.WriteHeader(404)
			_, _ = fmt.Fprint(w, `{"message":"No such container"}`)
		default:
			t.Errorf("unexpected route: %s", r.URL.Path)
			w.WriteHeader(500)
		}
	})
	g, err = newGatewayFixture(context.Background(), path, []Job{job})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	frontend, _ := socketServer(t, g.ServeHTTP)
	client, err := openFixture(context.Background(), frontend)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	journal := &startJournal{creationJournal: &creationJournal{job: job}}
	created, err := CreateJob(context.Background(), client, job, journal)
	if err != nil {
		t.Fatal(err)
	}
	// The collision request is forbidden independently of whether the original
	// still exists; the daemon never receives a name it could use as an ID alias.
	attempt := gatewayRequest(g, "POST", api+"/containers/create?name="+testID+"&platform=linux%2Famd64", job.JSON())
	if attempt.Code != 403 {
		t.Fatal("ID/name collision admitted")
	}
	if _, err := created.Start(context.Background()); err == nil {
		t.Fatal("missing original reported started")
	}
	if startedReplacement.Load() != 0 || replacement.Load() || journal.started != nil {
		t.Fatal("replacement mutated or false acknowledgment recorded")
	}
}

func TestGatewayRefusesBaselineIDReturnedByCreation(t *testing.T) {
	baseline := fmt.Sprintf(`[{"Id":%q,"Names":["/existing-database"]}]`, testID)
	g, job, mutations := gatewayFixture(t, baseline, fmt.Sprintf(`{"Id":%q,"Warnings":[]}`, testID))
	if gatewayRequest(g, "POST", jobCreatePath(job), job.JSON()).Code != 201 {
		t.Fatal("lost contradictory provider receipt")
	}
	if gatewayRequest(g, "POST", api+"/containers/"+testID+"/start", nil).Code != 403 || mutations.Load() != 1 {
		t.Fatal("adopted baseline container from contradictory response")
	}
}

func TestGatewayUnknownOutcomeFencesAllCopies(t *testing.T) {
	for _, mode := range []string{"disconnect", "failure"} {
		t.Run(mode, func(t *testing.T) {
			g, job, mutations := gatewayFixture(t, "[]", mode)
			copy := *g
			w := gatewayRequest(g, "POST", jobCreatePath(job), job.JSON())
			if w.Code != 502 || strings.Contains(w.Body.String(), "sensitive") {
				t.Fatal("unknown outcome accepted or leaked")
			}
			if gatewayRequest(&copy, "GET", "/version", nil).Code != 403 {
				t.Fatal("failed gateway copy remained active")
			}
			if gatewayRequest(g, "POST", jobCreatePath(job), job.JSON()).Code != 403 || mutations.Load() != 1 {
				t.Fatal("retried unknown creation")
			}
		})
	}
}

func TestGatewayExpiredOrCanceledRequestsNeverDispatch(t *testing.T) {
	for _, mode := range []string{"expired", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			g, job, mutations := gatewayFixture(t, "[]", fmt.Sprintf(`{"Id":%q,"Warnings":[]}`, testID))
			r := httptest.NewRequest("POST", jobCreatePath(job), bytes.NewReader(job.JSON()))
			r.Header.Set("Content-Type", "application/json")
			if mode == "expired" {
				g.state.jobs[job.Name()].job.request.ExpiresAt = time.Now().Add(-time.Second)
			} else {
				ctx, cancel := context.WithCancel(r.Context())
				cancel()
				r = r.WithContext(ctx)
			}
			w := httptest.NewRecorder()
			g.ServeHTTP(w, r)
			if w.Code < 400 || mutations.Load() != 0 {
				t.Fatal("expired or canceled approval dispatched")
			}
		})
	}
}
