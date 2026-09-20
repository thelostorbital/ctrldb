// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func TestJSONOutputRedactsValuesWithoutBreakingStructure(t *testing.T) {
	var output bytes.Buffer
	run := invocation{stdout: &output}
	input := map[string]any{
		"schema":     "ExampleV1",
		"generation": json.Number("18446744073709551615"),
		"nested":     map[string]any{"adminSessionMaxHours": 8, "password": "SYNTHETIC_PASSWORD_MARKER", "items": []any{true, nil, "password=SYNTHETIC_SECOND_MARKER"}},
		"secretRef":  "projects/example-project/secrets/application-uri",
	}
	if run.writeJSON(input) != ExitOK || !json.Valid(output.Bytes()) {
		t.Fatal("invalid JSON emitted")
	}
	if strings.Contains(output.String(), "SYNTHETIC_") {
		t.Fatal("secret emitted")
	}
	var result map[string]any
	decoder := json.NewDecoder(&output)
	decoder.UseNumber()
	if err := decoder.Decode(&result); err != nil {
		t.Fatal(err)
	}
	nested := result["nested"].(map[string]any)
	if result["generation"] != json.Number("18446744073709551615") || result["secretRef"] != input["secretRef"] || nested["password"] != "[redacted]" || len(nested["items"].([]any)) != 3 {
		t.Fatal("structure, integer precision or redaction lost")
	}
}

type shortJSONWriter struct{}

func (shortJSONWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

type failedJSONWriter struct{}

func (failedJSONWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestJSONOutputReturnsFailureWithoutPartialMarshal(t *testing.T) {
	var output bytes.Buffer
	run := invocation{stdout: &output}
	if run.writeJSON(make(chan int)) != ExitError || output.Len() != 0 {
		t.Fatal("marshal error leaked partial output")
	}
	for _, writer := range []io.Writer{shortJSONWriter{}, failedJSONWriter{}} {
		run.stdout = writer
		if run.writeJSON(map[string]bool{"ok": true}) != ExitError {
			t.Fatal("output failure hidden")
		}
	}
}
