// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostdocker

import (
	"context"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func TestPinnedBackendCanBindOnlyOneGatewayIncludingCopies(t *testing.T) {
	req, _ := jobFixture(t)
	now := time.Now().UTC().Truncate(time.Second)
	req.ExpiresAt = now.Add(time.Minute)
	job, err := RenderJob(req, now)
	if err != nil {
		t.Fatal(err)
	}
	var inventories atomic.Int32
	socket, connections := socketServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodGet {
			t.Error("binding attempted mutation")
		}
		switch r.URL.RequestURI() {
		case "/version":
			_, _ = fmt.Fprint(w, versionResponse)
		case api + "/info":
			_, _ = fmt.Fprint(w, infoResponse)
		case api + "/containers/json?all=true":
			inventories.Add(1)
			_, _ = fmt.Fprint(w, "[]")
		default:
			t.Error("unexpected backend request", r.URL.RequestURI())
			w.WriteHeader(400)
		}
	})
	client, err := openFixture(context.Background(), socket)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if g, err := client.BindJobs(context.Background(), nil); err == nil || g != nil {
		t.Fatal("invalid jobs accepted")
	}
	copy := *client
	defer copy.Close()
	type result struct {
		gateway *JobGateway
		err     error
	}
	results := make(chan result, 2)
	for _, c := range []*Client{client, &copy} {
		go func() { g, err := c.BindJobs(context.Background(), []Job{job}); results <- result{g, err} }()
	}
	var winner *JobGateway
	for range 2 {
		r := <-results
		if r.err == nil {
			if winner != nil || r.gateway == nil {
				t.Fatal("more than one gateway bound")
			}
			winner = r.gateway
		} else if r.gateway != nil {
			t.Fatal("failed bind returned gateway")
		}
	}
	if winner == nil {
		t.Fatal("no gateway bound")
	}
	defer winner.Close()
	if response := gatewayRequest(winner, http.MethodGet, api+"/info", nil); response.Code != 200 {
		t.Fatal("losing bind closed successful backend", response.Code)
	}
	if connections.Load() != 1 || inventories.Load() != 1 {
		t.Fatal("binding reconnected or repeated discovery", connections.Load(), inventories.Load())
	}
}

func TestPinnedGatewayBindingFailureCannotRetry(t *testing.T) {
	req, _ := jobFixture(t)
	now := time.Now().UTC().Truncate(time.Second)
	req.ExpiresAt = now.Add(time.Minute)
	job, err := RenderJob(req, now)
	if err != nil {
		t.Fatal(err)
	}
	var inventories atomic.Int32
	socket, connections := socketServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/version":
			_, _ = fmt.Fprint(w, versionResponse)
		case api + "/info":
			_, _ = fmt.Fprint(w, infoResponse)
		case api + "/containers/json":
			inventories.Add(1)
			_, _ = fmt.Fprint(w, "null")
		default:
			t.Error("unexpected backend request")
			w.WriteHeader(400)
		}
	})
	client, err := openFixture(context.Background(), socket)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for range 2 {
		if g, err := client.BindJobs(context.Background(), []Job{job}); err == nil || g != nil {
			t.Fatal("ambiguous namespace admitted")
		}
	}
	if inventories.Load() != 1 || connections.Load() != 1 {
		t.Fatal("failed binding retried")
	}
	select {
	case <-client.done:
	default:
		t.Fatal("ambiguous backend remained open")
	}
}
