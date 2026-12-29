// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestDiskGrowthSecretInventoryCountsEveryBillableReplica(t *testing.T) {
	now := fixedClock()
	identity := EscrowSinkIdentity{"root", "projects/example-project/secrets/ctrldb-staging-escrow-root", now.Add(-time.Hour)}
	regions := []string{"us-central1", "us-east1"}
	fixture := func() (map[string]any, []map[string]any) {
		secret := escrowSinkFixture(identity)
		replicas := func() []any {
			return []any{map[string]any{"location": "us-central1"}, map[string]any{"location": "us-east1"}}
		}
		secret["replication"] = map[string]any{"userManaged": map[string]any{"replicas": replicas()}}
		var rows []map[string]any
		for i, state := range []string{"ENABLED", "DISABLED", "DESTROYED", "DISABLED"} {
			r := map[string]any{"name": fmt.Sprintf("%s/versions/%d", identity.Name, i+1), "createTime": now.Add(-time.Minute).Format(time.RFC3339Nano), "state": state, "etag": `"synthetic-version"`, "clientSpecifiedPayloadChecksum": true, "replicationStatus": map[string]any{"userManaged": map[string]any{"replicas": replicas()}}}
			switch i {
			case 1:
				r["scheduledDestroyTime"] = now.Add(-time.Second).Format(time.RFC3339Nano)
			case 2:
				r["destroyTime"] = now.Add(-time.Second).Format(time.RFC3339Nano)
				delete(r, "replicationStatus")
			case 3:
				r["scheduledDestroyTime"] = now.Add(time.Hour).Format(time.RFC3339Nano)
			}
			rows = append(rows, r)
		}
		return secret, rows
	}
	parse := func(secret, rows []byte) (growthSecretInventory, error) {
		return parseGrowthSecretInventory(secret, rows, identity, "123456789", "staging", "escrow", regions, now)
	}
	secret, rows := fixture()
	got, err := parse(escrowTestJSON(t, secret), escrowTestJSON(t, rows))
	if err != nil || got.Enabled != 1 || got.Disabled != 2 || got.Destroyed != 1 || got.BillableReplicas != 6 || got.VersionsSHA256 == "" {
		t.Fatal("disabled versions omitted or destroyed version billed", got, err)
	}
	rows[0], rows[3] = rows[3], rows[0]
	for _, r := range rows {
		r["name"] = strings.Replace(r["name"].(string), "projects/example-project/", "projects/123456789/", 1)
		if status, ok := r["replicationStatus"].(map[string]any); ok {
			replicas := status["userManaged"].(map[string]any)["replicas"].([]any)
			replicas[0], replicas[1] = replicas[1], replicas[0]
		}
	}
	ordered, err := parse(escrowTestJSON(t, secret), escrowTestJSON(t, rows))
	if err != nil || ordered != got {
		t.Fatal("canonical ordering or project alias changed inventory", err)
	}
	for _, fault := range []string{"secret replaced", "foreign secret", "foreign project", "foreign version", "alias duplicate", "unknown state", "missing state", "future creation", "before secret", "missing etag", "bad etag", "missing replicas", "automatic", "wrong region", "duplicate region", "missing destruction", "future destruction", "destroyed enabled", "scheduled enabled", "scheduled before creation", "unknown field", "duplicate field", "case alias", "null", "trailing"} {
		t.Run(fault, func(t *testing.T) {
			s, items := fixture()
			switch fault {
			case "secret replaced":
				s["createTime"] = now.Format(time.RFC3339Nano)
			case "foreign secret":
				s["name"] = "projects/123456789/secrets/foreign"
			case "foreign project":
				items[0]["name"] = "projects/987654321/secrets/ctrldb-staging-escrow-root/versions/1"
			case "foreign version":
				items[0]["name"] = "projects/123456789/secrets/foreign/versions/1"
			case "alias duplicate":
				items[3]["name"] = "projects/123456789/secrets/ctrldb-staging-escrow-root/versions/1"
			case "unknown state":
				items[0]["state"] = "PENDING"
			case "missing state":
				delete(items[0], "state")
			case "future creation":
				items[0]["createTime"] = now.Add(time.Second).Format(time.RFC3339Nano)
			case "before secret":
				items[0]["createTime"] = identity.CreatedAt.Add(-time.Second).Format(time.RFC3339Nano)
			case "missing etag":
				delete(items[0], "etag")
			case "bad etag":
				items[0]["etag"] = "unquoted"
			case "missing replicas":
				delete(items[0], "replicationStatus")
			case "automatic":
				items[0]["replicationStatus"] = map[string]any{"automatic": map[string]any{}}
			case "wrong region":
				items[0]["replicationStatus"] = map[string]any{"userManaged": map[string]any{"replicas": []any{map[string]any{"location": "us-central1"}}}}
			case "duplicate region":
				items[0]["replicationStatus"] = map[string]any{"userManaged": map[string]any{"replicas": []any{map[string]any{"location": "us-central1"}, map[string]any{"location": "us-central1"}}}}
			case "missing destruction":
				delete(items[2], "destroyTime")
			case "future destruction":
				items[2]["destroyTime"] = now.Add(time.Second).Format(time.RFC3339Nano)
			case "destroyed enabled":
				items[0]["destroyTime"] = now.Format(time.RFC3339Nano)
			case "scheduled enabled":
				items[0]["scheduledDestroyTime"] = now.Add(time.Hour).Format(time.RFC3339Nano)
			case "scheduled before creation":
				items[1]["scheduledDestroyTime"] = identity.CreatedAt.Format(time.RFC3339Nano)
			case "unknown field":
				items[0]["extra"] = true
			}
			raw := escrowTestJSON(t, items)
			switch fault {
			case "duplicate field":
				raw = bytes.Replace(raw, []byte(`"state":"ENABLED"`), []byte(`"state":"ENABLED","state":"DESTROYED"`), 1)
			case "case alias":
				raw = bytes.Replace(raw, []byte(`"state"`), []byte(`"State"`), 1)
			case "null":
				raw = []byte("null")
			case "trailing":
				raw = append(raw, []byte(" []")...)
			}
			if v, e := parse(escrowTestJSON(t, s), raw); e == nil || v != (growthSecretInventory{}) {
				t.Fatal("ambiguous inventory accepted")
			}
		})
	}
	if v, e := parse(escrowTestJSON(t, secret), []byte("[]")); e != nil || v.BillableReplicas != 0 {
		t.Fatal("explicit empty inventory rejected", e)
	}
}
