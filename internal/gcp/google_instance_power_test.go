// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"testing"
)

func TestGoogleInstancePowerDispatchesOnceByNumericID(t *testing.T) {
	for _, action := range []string{"stop", "start"} {
		t.Run(action, func(t *testing.T) {
			target := sdkInstancePowerIDTarget{Account: "operator@example.com", Project: "example-project", Zone: "us-central1-a", InstanceID: "1234567890", RequestID: "0f6bba4e-3e2c-4b7a-9d4e-2a9f1c0b7d11", Action: action}
			before := mutationVersion([]string{"instance"})
			operation := `{"name":"operation-1","operationType":"` + action + `","status":"RUNNING","targetId":"1234567890"}`
			reader, requests, _ := drTransferReaderFixture(t, []drReply{{200, operation}})
			raw, err := reader.changeInstancePowerByID(context.Background(), target)
			if err != nil || string(raw) != operation || len(*requests) != 1 || mutationVersion([]string{"instance"}) != before+1 {
				t.Fatal("power change", err, string(raw))
			}
			r := (*requests)[0]
			if r.Method != "POST" || r.URL.EscapedPath() != "/compute/v1/projects/example-project/zones/us-central1-a/instances/1234567890/"+action || r.URL.Query().Get("requestId") != target.RequestID {
				t.Fatal("request changed", r.URL)
			}
		})
	}
	reader, requests, _ := drTransferReaderFixture(t, []drReply{{503, `{"error":{"code":503}}`}})
	target := sdkInstancePowerIDTarget{Account: "operator@example.com", Project: "example-project", Zone: "us-central1-a", InstanceID: "1234567890", RequestID: "0f6bba4e-3e2c-4b7a-9d4e-2a9f1c0b7d11", Action: "stop"}
	raw, err := reader.changeInstancePowerByID(context.Background(), target)
	if err == nil || len(*requests) != 1 || string(raw) != `{"category":"http","httpStatus":503,"outcome":"unknown","schema":"InstancePowerFailureV1"}` {
		t.Fatalf("uncertain power change %s %v", raw, err)
	}
	target.Action = "reset"
	if _, err := reader.changeInstancePowerByID(context.Background(), target); err == nil || len(*requests) != 1 {
		t.Fatal("unreviewed action dispatched")
	}
}
