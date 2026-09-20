// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostdocker

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func guardedGatewayFixture(t *testing.T, guard func(context.Context) error) (*Client, *JobGateway, Job, *atomic.Int32, *atomic.Int32, error) {
	t.Helper()
	req, _ := jobFixture(t)
	now := time.Now().UTC().Truncate(time.Second)
	req.ExpiresAt = now.Add(time.Minute)
	job, err := RenderJob(req, now)
	if err != nil {
		t.Fatal(err)
	}
	forwards, mutations := &atomic.Int32{}, &atomic.Int32{}
	socket, _ := socketServer(t, func(w http.ResponseWriter, r *http.Request) {
		forwards.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/version":
			_, _ = fmt.Fprint(w, versionResponse)
		case api + "/info":
			_, _ = fmt.Fprint(w, infoResponse)
		case api + "/containers/json":
			_, _ = fmt.Fprint(w, "[]")
		case api + "/containers/create":
			mutations.Add(1)
			w.WriteHeader(201)
			_, _ = fmt.Fprintf(w, `{"Id":%q,"Warnings":[]}`, testID)
		default:
			mutations.Add(1)
			t.Error("unexpected request")
			w.WriteHeader(400)
		}
	})
	client, err := openFixture(context.Background(), socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	gateway, err := client.BindJobsGuarded(context.Background(), []Job{job}, guard)
	if gateway != nil {
		t.Cleanup(gateway.Close)
	}
	return client, gateway, job, forwards, mutations, err
}
func TestGatewayGuardRefusesBeforeBindingAndAfterNamespaceDiscovery(t *testing.T) {
	for _, refuseAt := range []int32{1, 2} {
		t.Run(fmt.Sprint(refuseAt), func(t *testing.T) {
			var checks atomic.Int32
			client, gateway, _, requests, mutations, err := guardedGatewayFixture(t, func(context.Context) error {
				if checks.Add(1) == refuseAt {
					return errors.New("lost ownership")
				}
				return nil
			})
			if err == nil || gateway != nil || mutations.Load() != 0 {
				t.Fatal("guard refusal admitted gateway")
			}
			want := int32(2)
			if refuseAt == 2 {
				want = 3
				select {
				case <-client.done:
				default:
					t.Fatal("failed bound gateway left backend open")
				}
			}
			if requests.Load() != want {
				t.Fatal("continued after guard rejection", requests.Load())
			}
		})
	}
}
func TestGatewayRechecksGuardBeforeReadAndCreate(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			var refuse atomic.Bool
			client, gateway, job, requests, mutations, err := guardedGatewayFixture(t, func(context.Context) error {
				if refuse.Load() {
					return errors.New("changed host")
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			before := requests.Load()
			refuse.Store(true)
			route := api + "/info"
			var body []byte
			if method == http.MethodPost {
				route = jobCreatePath(job)
				body = job.body
			}
			response := gatewayRequest(gateway, method, route, body)
			if response.Code != http.StatusForbidden || requests.Load() != before || mutations.Load() != 0 {
				t.Fatal("rejected request reached backend", response.Code)
			}
			refuse.Store(false)
			if response := gatewayRequest(gateway, http.MethodGet, api+"/info", nil); response.Code != http.StatusForbidden {
				t.Fatal("guard failure retried")
			}
			select {
			case <-client.done:
			default:
				t.Fatal("guard failure kept backend open")
			}
		})
	}
}
func TestGatewayPassingGuardPreservesFixedJobRequest(t *testing.T) {
	var checks atomic.Int32
	_, gateway, job, _, mutations, err := guardedGatewayFixture(t, func(context.Context) error { checks.Add(1); return nil })
	if err != nil {
		t.Fatal(err)
	}
	if response := gatewayRequest(gateway, http.MethodPost, jobCreatePath(job), job.body); response.Code != 201 || mutations.Load() != 1 || checks.Load() != 3 {
		t.Fatal("valid guarded job was not forwarded exactly once", response.Code, checks.Load())
	}
}
