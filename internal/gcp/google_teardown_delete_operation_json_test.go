// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestGoogleTeardownDeleteOperationSDKJournalCompatibility(t *testing.T) {
	raw, err := os.ReadFile("testdata/teardown_delete_operation_sdk_compatibility.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Input        json.RawMessage
		SDKJSON      string
		Rejected     string
		StrictReject bool
	}
	if json.Unmarshal(raw, &cases) != nil || len(cases) != 2650 {
		t.Fatal("missing independent SDK fixtures")
	}
	for i, tc := range cases {
		got, err := googleTeardownDeleteOperationJSON(tc.Input)
		if tc.Rejected != "" || tc.StrictReject {
			if err == nil || len(got) != 0 {
				t.Fatalf("case%d accepted malformed response", i)
			}
			continue
		}
		if err != nil || string(got) != tc.SDKJSON+"\n" {
			t.Fatalf("case%d SDK bytes differ: %v\ngot %s\nwant %s", i, err, got, tc.SDKJSON)
		}
		record := func(response []byte) []byte {
			b, e := json.Marshal(struct {
				Response  json.RawMessage
				Succeeded bool
			}{response, true})
			if e != nil {
				t.Fatal(e)
			}
			return b
		}
		if !bytes.Equal(record(got), record([]byte(tc.SDKJSON))) {
			t.Fatalf("case%d journal bytes differ", i)
		}
	}
}

func TestGoogleTeardownDeleteOperationResponseBounds(t *testing.T) {
	for _, raw := range []string{`null`, `[]`, `{"name":"a","name":"b"}`, `{"Name":"ambiguous"}`, `{"description":"\ud800"}`, "{\"description\":\"\xff\"}", `{} {}`, strings.Repeat(" ", teardownDeleteResponseLimit+1), `{"future":"` + strings.Repeat("雪", teardownDeleteResponseLimit/6) + `"}`} {
		if got, err := googleTeardownDeleteOperationJSON([]byte(raw)); err == nil || len(got) != 0 {
			t.Fatal("invalid or oversized response accepted")
		}
	}
	// Include the SDK's separators and final newline in the exact process bound.
	prefix := `{"future": "`
	suffix := "\"}\n"
	size := teardownDeleteResponseLimit - len(prefix) - len(suffix)
	raw := `{"future":"` + strings.Repeat("x", size) + `"}`
	got, err := googleTeardownDeleteOperationJSON([]byte(raw))
	if err != nil || len(got) != teardownDeleteResponseLimit {
		t.Fatal("exact bound rejected", err, len(got))
	}
	raw = `{"future":"` + strings.Repeat("x", size+1) + `"}`
	if got, err = googleTeardownDeleteOperationJSON([]byte(raw)); err == nil || len(got) != 0 {
		t.Fatal("overflow accepted")
	}
}
