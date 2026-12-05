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

func TestEscrowStepVersionObservationCannotStandForCompleteEscrow(t *testing.T) {
	for _, fault := range []string{"none", "permission", "drift", "foreign key", "foreign parent", "extra claim", "empty", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			request, desired := escrowMetadataFixture(t)
			client, sdk := testReadClient(t, "valid", 30*time.Second)
			if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
				t.Fatal(err)
			}
			request.Versions = request.Versions[1:2]
			target := desired.Secrets()[1]
			items := escrowVersionListFixture(t, request.Versions[0])
			first := string(escrowTestJSON(t, items))
			if fault == "drift" {
				items[0]["state"] = "DISABLED"
			}
			name := strings.TrimPrefix(target.Name, "projects/example-project/secrets/")
			responseKey := "secrets_versions_list_" + name
			scriptResponseSequence(t, sdk, responseKey, first, string(escrowTestJSON(t, items)))
			if fault == "permission" {
				scriptResponse(t, sdk, responseKey+".1", "", 1)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "foreign key":
				request.Versions[0].Key = "application"
			case "foreign parent":
				request.Versions[0].Version = "projects/123456789/secrets/ctrldb-staging-escrow-root/versions/2"
			case "extra claim":
				request.Versions = append(request.Versions, request.Versions[0])
			case "empty":
				request.Versions = nil
			case "canceled":
				cancel()
			}
			got, err := client.ObserveEscrowStepVersion(ctx, "operator@example.invalid", request)
			if (err == nil) != (fault == "none") {
				t.Fatalf("observation result: %v", err)
			}
			if fault == "none" {
				if !got.FreshAt(fixedClock()) || !bytes.Contains(got.JSON(), []byte(`"schema":"EscrowStepVersionMetadataV1"`)) || !bytes.Contains(got.JSON(), []byte(`"hostValuesVerified":false`)) {
					t.Fatal("partial evidence is stale, ambiguous or overstates proof")
				}
				if _, err := escrowObservedVersions(got); err == nil {
					t.Fatal("one credential accepted as complete escrow")
				}
				if _, err := client.ObserveEscrowVersions(ctx, "operator@example.invalid", request); err == nil {
					t.Fatal("complete observer accepted one credential")
				}
			}
			log, readErr := os.ReadFile(filepath.Join(sdk, "commands.log"))
			if fault == "foreign key" || fault == "foreign parent" || fault == "extra claim" || fault == "empty" || fault == "canceled" {
				if !os.IsNotExist(readErr) {
					t.Fatal("invalid step reached the provider")
				}
				return
			}
			if readErr != nil {
				t.Fatal(readErr)
			}
			reads := 0
			for _, line := range strings.Split(string(log), "\n") {
				if strings.HasPrefix(line, "secrets ") {
					if !strings.HasPrefix(line, "secrets versions list "+name+" ") || strings.Contains(line, "--limit") || strings.Contains(line, "--filter=") {
						t.Fatal("step observation accessed a payload, another parent or a limited inventory")
					}
					reads++
				}
			}
			if fault == "none" && reads != 2 {
				t.Fatal("step did not bracket its exact version inventory")
			}
		})
	}
}
