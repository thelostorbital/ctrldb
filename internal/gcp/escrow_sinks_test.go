// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func escrowSinkFixture(identity EscrowSinkIdentity) map[string]any {
	return map[string]any{"name": strings.Replace(identity.Name, "projects/example-project/", "projects/123456789/", 1), "createTime": identity.CreatedAt.Format(time.RFC3339Nano), "etag": `"synthetic-etag"`, "labels": map[string]string{"managed-by": "ctrldb", "environment": "staging", "purpose": "escrow"}, "replication": map[string]any{"userManaged": map[string]any{"replicas": []any{map[string]any{"location": "us-central1"}}}}}
}

func TestEscrowSinkRefusesReplacementAndUnsafeConfiguration(t *testing.T) {
	_, desired := escrowMetadataFixture(t)
	target := desired.Secrets()[0]
	identity := EscrowSinkIdentity{target.Key, target.Name, fixedClock().Add(-time.Minute)}
	for _, fault := range []string{"none", "replacement", "foreign", "expiry", "rotation", "topics", "alias", "annotation", "automatic", "kms", "region", "labels", "null", "duplicate", "case", "trailing", "active-name", "active-number", "disabled-state", "nested-state", "null-state"} {
		t.Run(fault, func(t *testing.T) {
			value := escrowSinkFixture(identity)
			switch fault {
			case "replacement":
				value["createTime"] = fixedClock().Format(time.RFC3339Nano)
			case "foreign":
				value["name"] = "projects/987654321/secrets/ctrldb-staging-escrow-root"
			case "expiry":
				value["expireTime"] = fixedClock().Add(time.Hour).Format(time.RFC3339Nano)
			case "rotation":
				value["rotation"] = map[string]any{}
			case "topics":
				value["topics"] = []any{}
			case "alias":
				value["versionAliases"] = map[string]string{"active": "1"}
			case "annotation":
				value["annotations"] = map[string]string{}
			case "automatic":
				value["replication"] = map[string]any{"automatic": map[string]any{}}
			case "kms":
				value["replication"] = map[string]any{"userManaged": map[string]any{"replicas": []any{map[string]any{"location": "us-central1", "customerManagedEncryption": map[string]string{"kmsKeyName": "synthetic"}}}}}
			case "region":
				value["replication"] = map[string]any{"userManaged": map[string]any{"replicas": []any{map[string]any{"location": "europe-west1"}}}}
			case "labels":
				value["labels"] = map[string]string{"managed-by": "ctrldb", "environment": "foreign", "purpose": "escrow"}
			case "null":
				value["labels"] = nil
			case "active-name":
				value["state"] = "STATE_ACTIVE"
			case "active-number":
				value["state"] = 1
			case "disabled-state":
				value["state"] = "STATE_DISABLED"
			case "nested-state":
				value["replication"] = map[string]any{"state": "STATE_ACTIVE", "userManaged": map[string]any{"replicas": []any{map[string]any{"location": "us-central1"}}}}
			case "null-state":
				value["state"] = nil
			}
			raw := escrowTestJSON(t, value)
			switch fault {
			case "duplicate":
				raw = append([]byte(`{"etag":"another",`), raw[1:]...)
			case "case":
				raw = bytes.Replace(raw, []byte(`"name"`), []byte(`"Name"`), 1)
			case "trailing":
				raw = append(raw, []byte(`{}`)...)
			}
			got, err := parseEscrowSink(raw, identity, "123456789", "staging", desired.ReplicationRegions())
			if fault == "none" || fault == "active-name" || fault == "active-number" {
				want, wantErr := parseEscrowSink(escrowTestJSON(t, escrowSinkFixture(identity)), identity, "123456789", "staging", desired.ReplicationRegions())
				if err != nil || wantErr != nil || got.Identity != identity || got.ConfigurationSHA256 == "" || got != want {
					t.Fatal("valid sink refused or its canonical metadata changed", err)
				}
			} else if err == nil {
				t.Fatal("unsafe sink accepted")
			}
		})
	}
}

func TestEscrowSinksReadTwiceAndRejectPartialEvidence(t *testing.T) {
	for _, fault := range []string{"none", "drift", "permission", "canceled", "foreign", "expired"} {
		t.Run(fault, func(t *testing.T) {
			request, desired := escrowMetadataFixture(t)
			client, sdk := testReadClient(t, "valid", 30*time.Second)
			client.reuseIdentities()
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			identities := []EscrowSinkIdentity{}
			for i, target := range desired.Secrets() {
				identity := EscrowSinkIdentity{target.Key, target.Name, fixedClock().Add(-time.Minute)}
				identities = append(identities, identity)
				value := escrowSinkFixture(identity)
				first := string(escrowTestJSON(t, value))
				if fault == "drift" && i == 0 {
					value["etag"] = `"changed"`
				}
				key := "secrets_describe_" + strings.TrimPrefix(target.Name, "projects/example-project/secrets/")
				scriptResponseSequence(t, sdk, key, first, string(escrowTestJSON(t, value)))
				if fault == "permission" && i == 0 {
					scriptResponse(t, sdk, key+".1", "", 1)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			if fault == "foreign" {
				identities[0].Name = "projects/foreign-project/secrets/other"
			}
			if fault == "expired" {
				calls := 0
				client.clock = func() time.Time {
					calls++
					if calls == 1 {
						return fixedClock()
					}
					return fixedClock().Add(time.Hour)
				}
			}
			got, err := client.ObserveEscrowSinks(ctx, "operator@example.invalid", request.Configuration, identities)
			if fault == "none" {
				if err != nil || !got.Matches("operator@example.invalid", desired, fixedClock()) || got.Matches("other@example.invalid", desired, fixedClock()) || got.Matches("operator@example.invalid", desired, fixedClock().Add(time.Minute)) {
					t.Fatal("bad evidence binding", err)
				}
				copy := got.JSON()
				copy[0] = '!'
				if got.JSON()[0] != '{' || !bytes.Contains(got.JSON(), []byte(`"IAMVerified":false`)) {
					t.Fatal("mutable or overstated evidence")
				}
			} else if err == nil || got.SHA256() != "" {
				t.Fatal("partial evidence accepted")
			}
			log, logErr := os.ReadFile(filepath.Join(sdk, "commands.log"))
			if fault == "canceled" || fault == "foreign" {
				if !os.IsNotExist(logErr) {
					t.Fatal("invalid request dispatched")
				}
				return
			}
			if logErr != nil {
				t.Fatal(logErr)
			}
			// Each provider read (served through the emulated fixture) is an
			// exact secret metadata get; no list, version or IAM call.
			for _, line := range strings.Split(string(log), "\n") {
				if strings.HasPrefix(line, "secrets ") && !strings.HasPrefix(line, "secrets describe ") {
					t.Fatal("unexpected secret command", line)
				}
			}
			if fault == "none" && strings.Count(string(log), "secrets describe ") != 8 {
				t.Fatal("missing second observation")
			}
		})
	}
}
