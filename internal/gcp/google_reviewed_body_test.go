// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	crmv1 "google.golang.org/api/cloudresourcemanager/v1"
	compute "google.golang.org/api/compute/v1"
)

// sendReviewed encodes value as the generated client would and applies the
// reviewed overlay the single-dispatch transport performs.
func sendReviewed(t *testing.T, ctx context.Context, value any) (map[string]any, error) {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://compute.googleapis.com/x", bytes.NewReader(encoded))
	if err := applyReviewedBody(req); err != nil {
		return nil, err
	}
	raw, _ := io.ReadAll(req.Body)
	if int64(len(raw)) != req.ContentLength {
		t.Fatal("content length not updated")
	}
	var sent map[string]any
	if json.Unmarshal(raw, &sent) != nil {
		t.Fatal("overlaid body is not JSON")
	}
	return sent, nil
}

func TestReviewedBodySendsReviewedZeroValues(t *testing.T) {
	reviewed := json.RawMessage(`{"name":"vm","disks":[{"autoDelete":false,"boot":true},{"autoDelete":false}],"networkInterfaces":[{"accessConfigs":[]}],"scheduling":{"automaticRestart":true,"preemptible":false}}`)
	var instance compute.Instance
	if err := decodeReviewedBody(reviewed, &instance); err != nil {
		t.Fatal(err)
	}
	instance.MachineType = "zones/us-central1-a/machineTypes/e2-medium" // set by code after decode
	sent, err := sendReviewed(t, withReviewedBody(context.Background(), "", reviewed), &instance)
	if err != nil {
		t.Fatal(err)
	}
	disks := sent["disks"].([]any)
	if disks[0].(map[string]any)["autoDelete"] != false || disks[1].(map[string]any)["autoDelete"] != false || disks[0].(map[string]any)["boot"] != true {
		t.Fatal("reviewed false lost", sent)
	}
	if access, ok := sent["networkInterfaces"].([]any)[0].(map[string]any)["accessConfigs"].([]any); !ok || len(access) != 0 {
		t.Fatal("reviewed empty list lost", sent)
	}
	if sent["scheduling"].(map[string]any)["preemptible"] != false || sent["machineType"] != instance.MachineType || sent["name"] != "vm" {
		t.Fatal("overlay changed or dropped a value", sent)
	}
}

func TestReviewedBodyOverlaysNamedMember(t *testing.T) {
	reviewed := json.RawMessage(`{"bindings":[{"role":"roles/viewer","members":["user:a@example.com"]}],"etag":"BwY=","version":0}`)
	var policy crmv1.Policy
	if err := decodeReviewedBody(reviewed, &policy); err != nil {
		t.Fatal(err)
	}
	request := &crmv1.SetIamPolicyRequest{Policy: &policy, UpdateMask: "bindings,etag"}
	sent, err := sendReviewed(t, withReviewedBody(context.Background(), "policy", reviewed), request)
	if err != nil {
		t.Fatal(err)
	}
	if sent["updateMask"] != "bindings,etag" || sent["policy"].(map[string]any)["version"] != float64(0) {
		t.Fatal("member overlay", sent)
	}
	if _, err := sendReviewed(t, withReviewedBody(context.Background(), "absent", reviewed), request); err == nil {
		t.Fatal("missing member accepted")
	}
}

func TestReviewedBodyRefusesUnknownFieldsAndLeavesOtherRequests(t *testing.T) {
	var network compute.Network
	if decodeReviewedBody(json.RawMessage(`{"name":"n","unexpected":true}`), &network) == nil {
		t.Fatal("unknown field accepted")
	}
	if decodeReviewedBody(json.RawMessage(`{"name":"n"} {}`), &network) == nil {
		t.Fatal("trailing document accepted")
	}
	sent, err := sendReviewed(t, context.Background(), &compute.Network{Name: "n"})
	if err != nil || len(sent) != 1 || sent["name"] != "n" {
		t.Fatal("request without reviewed body changed", sent, err)
	}
}

func TestJSONValuesEqual(t *testing.T) {
	decode := func(raw string) any {
		value, ok := decodeJSONValue([]byte(raw))
		if !ok {
			t.Fatal(raw)
		}
		return value
	}
	same := `{"a":[1,"x",true,null,{"b":2.50}]}`
	if !jsonValuesEqual(decode(same), decode(` { "a" : [1, "x", true, null, {"b": 2.50}] } `)) {
		t.Fatal("equal documents differ")
	}
	for _, other := range []string{`{"a":[1,"x",true,null,{"b":2.5}]}`, `{"a":[1,"x",true,null]}`, `{"a":[1,"x",false,null,{"b":2.50}]}`, `{"a":[1,"x",true,null,{"b":2.50}],"c":1}`} {
		if jsonValuesEqual(decode(same), decode(other)) {
			t.Fatal("different documents equal", other)
		}
	}
}
