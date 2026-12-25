// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"os"
	"testing"
)

func TestBootstrapExecutionSDKProjection(t *testing.T) {
	raw, err := os.ReadFile("testdata/bootstrap_execution_sdk_compatibility.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		CorrectedFormat string `json:"correctedFormat"`
		Cases           []struct {
			Name     string          `json:"name"`
			Original json.RawMessage `json:"original"`
			Expected json.RawMessage `json:"expected"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil || fixture.CorrectedFormat != bootstrapExecutionListFormat || len(fixture.Cases) != 14 {
		t.Fatal("SDK projection fixture does not cover the production format", err)
	}
	for _, test := range fixture.Cases {
		t.Run(test.Name, func(t *testing.T) {
			want := test.Name == "complete" || test.Name == "equal_time_name_tie" || test.Name == "int64_strings" || test.Name == "empty" || test.Name == "two_started_order"
			got, err := bootstrapExecutionsTerminal(test.Expected, "example-project", "123456789", "example-job", runTestNow)
			if err != nil || got != want {
				t.Fatalf("SDK condition projection: terminal=%v want=%v err=%v", got, want, err)
			}
			if want && test.Name != "empty" {
				old, oldErr := bootstrapExecutionsTerminal(test.Original, "example-project", "123456789", "example-job", runTestNow)
				if oldErr != nil || old {
					t.Fatal("fixture does not reproduce dropped SDK conditions", oldErr)
				}
			}
		})
	}
}
