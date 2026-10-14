// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestDiskGrowthResizeConfirmationRequiresOwnedOriginalDispatch(t *testing.T) {
	for _, fault := range []string{"none", "no dispatch", "no owner", "canceled", "journal tampered", "outcome collision", "wrong project", "wrong operation", "unchanged capacity", "larger capacity", "changed boot", "changed data type"} {
		t.Run(fault, func(t *testing.T) {
			c, runtime, j, owner, gate, calls, sdk := resizeJournalFixture(t)
			raw, _, err := j.execute(context.Background(), c, runtime, owner, gate)
			if err != nil {
				t.Fatal("dispatch", err)
			}
			if j.submitted == nil {
				t.Fatal("missing original submission")
			}
			// Mutating the detached return cannot change the journal's dispatch binding.
			returned := append([]byte(nil), raw...)
			raw[0] = '!'
			if j.submitted.response[0] != '{' {
				t.Fatal("submission aliases provider bytes")
			}
			review, err := j.approval.ReviewedDiskGrowth()
			if err != nil {
				t.Fatal(err)
			}
			scriptResponse(t, sdk, "projects_describe_example-project", `{"projectId":"example-project","projectNumber":"`+review.ProjectNumber+`","lifecycleState":"ACTIVE"}`, 0)
			scriptResponse(t, sdk, "compute_operations_describe_"+j.submitted.operationName, string(returned), 0)
			original, _, boot, data := hostDiskFixture(t)
			replace := strings.NewReplacer(original.Instance.Name, j.host.Instance.Name, original.Boot.Name, j.host.Boot.Name, original.Data.Name, j.host.Data.Name, original.Instance.CreatedAt.Format(time.RFC3339Nano), j.host.Instance.CreatedAt.Format(time.RFC3339Nano))
			grown := capacityResponse(replace.Replace(data), "200", j.oldData.Type)
			scriptResponse(t, sdk, "compute_disks_describe_2002", grown, 0)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "no dispatch":
				j.submitted = nil
			case "no owner":
				owner = nil
			case "canceled":
				cancel()
			case "journal tampered":
				if err := os.WriteFile(j.path("submission"), []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
			case "outcome collision":
				if err := os.WriteFile(j.path("outcome"), []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
			case "wrong project":
				scriptResponse(t, sdk, "projects_describe_example-project", `{"projectId":"example-project","projectNumber":"999999999999","lifecycleState":"ACTIVE"}`, 0)
			case "wrong operation":
				var operation map[string]any
				if err := json.Unmarshal(returned, &operation); err != nil {
					t.Fatal(err)
				}
				operation["id"] = "3999"
				changed, err := json.Marshal(operation)
				if err != nil {
					t.Fatal(err)
				}
				scriptResponse(t, sdk, "compute_operations_describe_"+j.submitted.operationName, string(changed), 0)
			case "unchanged capacity":
				scriptResponse(t, sdk, "compute_disks_describe_2002", capacityResponse(replace.Replace(data), "100", j.oldData.Type), 0)
			case "larger capacity":
				scriptResponse(t, sdk, "compute_disks_describe_2002", capacityResponse(replace.Replace(data), "201", j.oldData.Type), 0)
			case "changed boot":
				scriptResponse(t, sdk, "compute_disks_describe_2001", capacityResponse(replace.Replace(boot), "21", j.boot.Type), 0)
			case "changed data type":
				scriptResponse(t, sdk, "compute_disks_describe_2002", capacityResponse(replace.Replace(data), "200", "pd-ssd"), 0)
			}
			confirmed, err := j.confirm(ctx, c, owner)
			if fault == "none" {
				if err != nil || confirmed.journal != j || len(j.records["verified"].data) == 0 || !confirmed.observation.capacity.Matches(j.host, j.boot, HostDiskCapacity{200, j.oldData.Type}, c.clock().UTC()) {
					t.Fatal("confirmation", err)
				}
			} else {
				if err == nil || confirmed.journal != nil || len(j.records["verified"].data) > 0 {
					t.Fatal("unsafe confirmation")
				}
			}
			if strings.Contains(fault, "capacity") || strings.HasPrefix(fault, "changed ") {
				var outcome struct {
					Operation        json.RawMessage
					CapacityVerified bool
				}
				if json.Unmarshal(j.records["outcome"].data, &outcome) != nil || len(outcome.Operation) == 0 || string(outcome.Operation) == "null" || outcome.CapacityVerified {
					t.Fatal("lost partial operation evidence")
				}
			}
			before := len(providerCommandLog(t, sdk))
			if _, err := j.confirm(context.Background(), c, owner); err == nil {
				t.Fatal("confirmation reopened")
			}
			if len(providerCommandLog(t, sdk)) != before {
				t.Fatal("confirmation repeated provider reads")
			}
			dispatched, err := os.ReadFile(calls)
			if err != nil || string(dispatched) != "x" {
				t.Fatal("resize repeated", err)
			}
		})
	}
}
