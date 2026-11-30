// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

// nativeNetworkSims keeps, per scripted network fake, the operations and
// created resources the simulated official-client writes produced.
var nativeNetworkSims sync.Map

type nativeNetworkSim struct {
	mu      sync.Mutex
	next    int
	created map[string]string
}

// hasCreated reports whether a simulated insert produced the resource at
// path (its recorded creation output may be malformed or empty).
func (sim *nativeNetworkSim) hasCreated(path string) bool {
	_, ok := sim.created[path]
	return ok
}

var nativeNetworkCollections = map[string][]string{
	"networks": {"networks"}, "subnetworks": {"networks", "subnets"}, "routers": {"routers"}, "firewalls": {"firewall-rules"},
}

// simulateNativeNetworkWrite serves a bootstrap network write the selected
// official client sends from the same scripted fake the SDK command used:
// the write consumes the next scripted step and is recorded as the
// equivalent command, its operation completes on the first poll, and the
// creation readback returns the scripted creation row. Tests keep their
// script and their command-count assertions.
func simulateNativeNetworkWrite(t *testing.T, req *http.Request, fake *networkFake) (*http.Response, bool) {
	t.Helper()
	value, _ := nativeNetworkSims.LoadOrStore(fake, &nativeNetworkSim{created: map[string]string{}})
	sim := value.(*nativeNetworkSim)
	sim.mu.Lock()
	defer sim.mu.Unlock()
	respond := func(status int, body string) (*http.Response, bool) {
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: req}, true
	}
	parts := strings.Split(strings.TrimPrefix(req.URL.Path, "/compute/v1/projects/"), "/")
	scope := ""
	if len(parts) > 2 {
		scope = "/compute/v1/projects/" + strings.Join(parts[:len(parts)-1], "/")
	}
	collection := parts[len(parts)-1]
	switch {
	case req.Method == http.MethodPost && nativeNetworkCollections[collection] != nil:
		raw, _ := io.ReadAll(req.Body)
		var body struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(raw, &body) != nil || body.Name == "" {
			t.Fatal("simulated network insert body", string(raw))
		}
		args := append(append(append([]string{"compute"}, nativeNetworkCollections[collection]...), "create", body.Name), networkRequestScope(parts, false)...)
		result, err := fake.Run(req.Context(), runner.Request{Arguments: args})
		if err != nil || result.ExitCode != 0 {
			return respond(503, `{"error":{"code":503,"message":"scripted failure"}}`)
		}
		var rows []json.RawMessage
		var row struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(result.Stdout, &rows) != nil || len(rows) != 1 || json.Unmarshal(rows[0], &row) != nil {
			// The creation readback returns the malformed output unchanged.
			sim.next++
			sim.created[req.URL.Path+"/"+body.Name] = string(result.Stdout)
			return respond(200, fmt.Sprintf(`{"name":"operation-sim-%d","status":"RUNNING"}`, sim.next))
		}
		sim.next++
		sim.created[req.URL.Path+"/"+body.Name] = string(rows[0])
		return respond(200, fmt.Sprintf(`{"name":"operation-sim-%d","targetId":%q,"status":"RUNNING"}`, sim.next, row.ID))
	case req.Method == http.MethodDelete && len(parts) > 2 && nativeNetworkCollections[parts[len(parts)-2]] != nil:
		kind := parts[len(parts)-2]
		args := append(append(append([]string{"compute"}, nativeNetworkCollections[kind]...), "delete", collection), networkRequestScope(parts, false)...)
		result, err := fake.Run(req.Context(), runner.Request{Arguments: args})
		if err != nil || result.ExitCode != 0 {
			return respond(503, `{"error":{"code":503,"message":"scripted failure"}}`)
		}
		sim.next++
		return respond(200, fmt.Sprintf(`{"name":"operation-sim-%d","targetId":%q,"status":"RUNNING"}`, sim.next, collection))
	case req.Method == http.MethodGet && strings.HasSuffix(scope, "/routers") && validNetworkID(collection) && req.URL.RawQuery == "":
		// The NAT patch first reads its parent router by numeric ID.
		router := strings.Replace(strings.TrimSuffix(strings.TrimPrefix(presentRouter, "["), "]"), `"id":"`+routerIncarnation+`"`, `"id":"`+collection+`"`, 1)
		return respond(200, router)
	case req.Method == http.MethodPatch && strings.HasSuffix(scope, "/routers") && validNetworkID(collection):
		raw, _ := io.ReadAll(req.Body)
		var body struct {
			NATs []struct {
				Name string `json:"name"`
			} `json:"nats"`
		}
		if json.Unmarshal(raw, &body) != nil || len(body.NATs) == 0 || body.NATs[len(body.NATs)-1].Name == "" {
			t.Fatal("simulated NAT patch body", string(raw))
		}
		region := parts[len(parts)-3]
		args := []string{"compute", "routers", "nats", "create", body.NATs[len(body.NATs)-1].Name, "--router=" + collection, "--region=" + region, "--project=" + parts[0]}
		result, err := fake.Run(req.Context(), runner.Request{Arguments: args})
		if err != nil || result.ExitCode != 0 {
			return respond(503, `{"error":{"code":503,"message":"scripted failure"}}`)
		}
		sim.next++
		return respond(200, fmt.Sprintf(`{"name":"operation-sim-%d","targetId":%q,"status":"RUNNING"}`, sim.next, collection))
	case req.Method == http.MethodGet && strings.HasSuffix(scope, "/operations") && strings.HasPrefix(collection, "operation-sim-"):
		return respond(200, `{"name":"`+collection+`","status":"DONE"}`)
	case req.Method == http.MethodGet && sim.hasCreated(req.URL.Path) && req.URL.Query().Get("fields") == googleNetworkCreationProjection:
		return respond(200, sim.created[req.URL.Path])
	}
	return nil, false
}
