// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestPolicySeedsRejectIncompleteOrAmbiguousApprovalsBeforeWrites(t *testing.T) {
	ctx := context.Background()
	v1, v2 := fixtureEnvelope(t), fixtureEnvelopeV2(t)
	for _, version := range []string{"v1", "v2"} {
		t.Run(version, func(t *testing.T) {
			seed := func(store ControlStore) error {
				if version == "v1" {
					_, err := SeedControlStore(ctx, store, v1)
					return err
				}
				_, err := SeedControlStoreV2(ctx, store, v2, fixtureNow.Add(3*time.Minute))
				return err
			}
			good := NewMemoryControlStore()
			if err := seed(good); err != nil {
				t.Fatal(err)
			}
			for _, path := range good.Names() {
				name := ControlObjectName{value: path}
				if !strings.HasPrefix(name.String(), "policy/") {
					continue
				}
				original, err := good.Read(ctx, name)
				if err != nil {
					t.Fatal(err)
				}
				var fields map[string]json.RawMessage
				if err := json.Unmarshal(original.Content, &fields); err != nil {
					t.Fatal(err)
				}
				for key := range fields {
					faults := []string{"missing", "null", "case", "duplicate"}
					if key == "ceilingMicros" || key == "estimatedRunMicros" {
						faults = append(faults, "negative")
					}
					if key == "approvedBy" || key == "sha256" {
						faults = append(faults, "invalid")
					}
					for _, fault := range faults {
						t.Run(name.String()+"/"+key+"/"+fault, func(t *testing.T) {
							var changed map[string]json.RawMessage
							if err := json.Unmarshal(original.Content, &changed); err != nil {
								t.Fatal(err)
							}
							switch fault {
							case "negative":
								changed[key] = []byte("-1")
							case "invalid":
								changed[key] = []byte(`"invalid"`)
							case "missing":
								delete(changed, key)
							case "null":
								changed[key] = []byte("null")
							case "case":
								changed[strings.ToUpper(key)] = changed[key]
								delete(changed, key)
							}
							raw, err := json.Marshal(changed)
							if err != nil {
								t.Fatal(err)
							}
							if fault == "duplicate" {
								raw = append([]byte(`{"`+key+`":`+string(fields[key])+`,`), raw[1:]...)
							}
							store := NewMemoryControlStore()
							if _, err := store.Create(ctx, name, raw); err != nil {
								t.Fatal(err)
							}
							if err := seed(store); !errors.Is(err, ErrSeedIncompatible) {
								t.Fatalf("accepted %s %s: %v", key, fault, err)
							}
							after, err := store.Read(ctx, name)
							if err != nil || !bytes.Equal(after.Content, raw) || len(store.Names()) != 1 {
								t.Fatal("rejection modified existing state or created partial seeds", err)
							}
						})
					}
				}
				// Historical compatible approvals can retain different formatting and
				// approvers; strict fields must not require byte-identical re-creation.
				fields["approvedBy"] = []byte(`"prior-operator@example.invalid"`)
				if _, ok := fields["estimatedRunMicros"]; ok {
					fields["estimatedRunMicros"] = []byte("0")
				}
				pretty, err := json.MarshalIndent(fields, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				store := NewMemoryControlStore()
				if _, err := store.Create(ctx, name, pretty); err != nil {
					t.Fatal(err)
				}
				if err := seed(store); err != nil {
					t.Fatal("compatible policy rejected", err)
				}
				after, err := store.Read(ctx, name)
				if err != nil || !bytes.Equal(after.Content, pretty) {
					t.Fatal("compatible policy rewritten", err)
				}
			}
		})
	}
}
