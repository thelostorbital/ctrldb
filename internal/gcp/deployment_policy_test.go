// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func TestDeploymentPolicyReadsBothOriginalGenerations(t *testing.T) {
	for _, fault := range []string{"none", "missing-policy", "missing-ceiling", "policy-changed", "ceiling-changed", "hash", "ceiling", "missing-approver", "corrupt", "denied", "bucket-replaced", "expired-access", "canceled", "expired-during-read", "rollback-during-read", "canceled-during-read", "foreign-project", "seed-empty", "seed-policy-only", "seed-ceiling-only", "seed-complete", "seed-appeared", "seed-disappeared", "seed-wrong-content"} {
		t.Run(fault, func(t *testing.T) {
			initial := strings.HasPrefix(fault, "seed-")
			mode := "released"
			if fault == "bucket-replaced" || fault == "expired-access" || fault == "foreign-project" {
				mode = fault
			}
			c, runtime, a, access, sdk := currentDeploymentLockFixture(t, mode)
			now := fixedClock()
			plan, err := provision.Parse(a.PlanJSON())
			if err != nil {
				t.Fatal(err)
			}
			review, err := plan.Review(now)
			if err != nil {
				t.Fatal(err)
			}
			policy := control.ApprovedPolicyV1{Schema: control.ApprovedPolicySchemaV1, SHA256: review.PolicySHA256, ApprovedBy: a.Scope().Account, PlanID: "plan-1111111111111111"}
			ceiling := control.CostCeilingV1{Schema: control.CostCeilingSchemaV1, Environment: a.Scope().Environment, CeilingMicros: review.MonthlyCostCeilingMicros, EstimatedRunMicros: 1, Currency: "USD", ApprovedBy: a.Scope().Account, PlanID: "plan-2222222222222222"}
			if fault == "hash" {
				policy.SHA256 = strings.Repeat("f", 64)
			}
			if fault == "ceiling" {
				ceiling.CeilingMicros++
			}
			names := []string{"policy/" + a.Scope().Environment + "/manifest-approved.json", "policy/" + a.Scope().Environment + "/cost-ceiling.json"}
			bodies := [][]byte{}
			metadata := []string{}
			for i, value := range []any{policy, ceiling} {
				raw, err := json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				if fault == "missing-approver" && i == 0 {
					var fields map[string]any
					if json.Unmarshal(raw, &fields) != nil {
						t.Fatal("fixture")
					}
					delete(fields, "approvedBy")
					raw, err = json.Marshal(fields)
					if err != nil {
						t.Fatal(err)
					}
				}
				if initial && fault != "seed-wrong-content" {
					seeds, err := control.DeploymentPolicySeedObjects(a, 123, now)
					if err != nil {
						t.Fatal(err)
					}
					raw = seeds[i].Content
				}
				bodies = append(bodies, raw)
				var crc [4]byte
				binary.BigEndian.PutUint32(crc[:], control.DescribeContent(raw).CRC32C)
				wire := map[string]any{"bucket": access.original.Identity.Name, "name": names[i], "generation": strconv.Itoa(125 + i), "metageneration": "1", "size": strconv.Itoa(len(raw)), "crc32c_hash": base64.StdEncoding.EncodeToString(crc[:]), "timeCreated": now.Add(-time.Second).Format(time.RFC3339Nano)}
				encoded, err := json.Marshal([]any{wire})
				if err != nil {
					t.Fatal(err)
				}
				metadata = append(metadata, string(encoded))
				if fault == "corrupt" && i == 0 {
					raw = append(raw, ' ')
				}
				pinned := objectURL(access.original.Identity.Name, names[i]) + "#" + strconv.Itoa(125+i)
				scriptResponse(t, sdk, "storage_cat_"+strings.ReplaceAll(pinned, "/", "_"), string(raw), 0)
			}
			responses := []string{metadata[0], metadata[1], metadata[0], metadata[1]}
			if initial {
				switch fault {
				case "seed-empty":
					responses = []string{"[]", "[]", "[]", "[]"}
				case "seed-policy-only":
					responses[1], responses[3] = "[]", "[]"
				case "seed-ceiling-only":
					responses[0], responses[2] = "[]", "[]"
				case "seed-appeared":
					responses[0] = "[]"
				case "seed-disappeared":
					responses[2] = "[]"
				}
			}
			if fault == "missing-policy" {
				responses[0] = "[]"
			}
			if fault == "missing-ceiling" {
				responses[1] = "[]"
			}
			if fault == "policy-changed" {
				responses[2] = strings.ReplaceAll(responses[2], `"generation":"125"`, `"generation":"127"`)
			}
			if fault == "ceiling-changed" {
				responses[3] = strings.ReplaceAll(responses[3], `"generation":"126"`, `"generation":"127"`)
			}
			quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
			counter := runtime.python + ".policy-count"
			script := "#!/bin/sh\n" + lockFixtureIdentityScript(mode) + "n=0; if [ -f " + quote(counter) + " ]; then n=$(cat " + quote(counter) + "); fi\ncase \"$n\" in\n"
			// Each metadata call must request the exact policy object, not a prefix list.
			for i, response := range responses {
				target := sdkRecordReadTarget{Account: a.Scope().Account, Project: a.Scope().Project, Bucket: access.original.Identity.Name, Object: names[i%2], Mode: "get"}
				targetRaw, err := json.Marshal(target)
				if err != nil {
					t.Fatal(err)
				}
				script += strconv.Itoa(i) + ") [ \"$6\" = " + quote(string(targetRaw)) + " ] || exit 87\nprintf '%s' " + quote(strconv.Itoa(i+1)) + " > " + quote(counter) + "\nprintf '%s' " + quote(response) + ";;\n"
			}
			script += "*) exit 89;;\nesac\n"
			if fault == "denied" {
				script = "#!/bin/sh\nexit 23\n"
			}
			if err := os.WriteFile(runtime.python, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			if strings.HasSuffix(fault, "-during-read") {
				c.clock = func() time.Time {
					count, _ := os.ReadFile(counter)
					if string(count) == "2" {
						switch fault {
						case "expired-during-read":
							return access.validUntil
						case "rollback-during-read":
							return now.Add(-time.Second)
						case "canceled-during-read":
							cancel()
						}
					}
					return now
				}
			}
			var got deploymentPolicyObservation
			if initial {
				got, err = c.observeDeploymentPolicySeedState(ctx, runtime, a, access, 123)
			} else {
				got, err = c.observeDeploymentPolicy(ctx, runtime, a, access)
			}
			validSeed := fault == "seed-empty" || fault == "seed-policy-only" || fault == "seed-ceiling-only" || fault == "seed-complete"
			if fault != "none" && !validSeed {
				if err == nil || len(got.document) > 0 {
					t.Fatal("invalid policy observation accepted", fault)
				}
				return
			}
			if initial {
				if err != nil || !got.freshForSeedState(a, access.original, now) || got.freshForSeedState(a, access.original, access.validUntil) || len(got.records) != 2 {
					t.Fatal("initial state unavailable", err)
				}
				complete := fault == "seed-complete"
				if got.freshFor(a, access.original, now) != complete {
					t.Fatal("partial state treated as complete")
				}
				for i, record := range got.records {
					exists := responses[i] != "[]"
					if record.Exists != exists || record.Name != names[i] || string(record.Before) != responses[i] || string(record.After) != responses[i+2] {
						t.Fatal("presence evidence lost")
					}
					if exists {
						if string(record.Content) != string(bodies[i]) || uint64(record.Descriptor.Generation) != uint64(125+i) {
							t.Fatal("original seed lost")
						}
					} else if len(record.Content) != 0 || record.Descriptor.Generation != 0 {
						t.Fatal("absent object acquired content")
					}
				}
				return
			}
			if err != nil || !got.freshFor(a, access.original, now) || got.freshFor(a, access.original, access.validUntil) {
				t.Fatal("valid observation unavailable", err)
			}
			var wire struct{ Records []deploymentPolicyRecord }
			if json.Unmarshal(got.document, &wire) != nil || len(wire.Records) != 2 {
				t.Fatal("missing evidence")
			}
			for i, r := range wire.Records {
				if r.Name != names[i] || uint64(r.Descriptor.Generation) != uint64(125+i) || string(r.Content) != string(bodies[i]) || len(r.Before) == 0 || len(r.After) == 0 {
					t.Fatal("original record evidence lost")
				}
			}
		})
	}
}
