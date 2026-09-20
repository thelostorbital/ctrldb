// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"fmt"
	"testing"
)

func TestBucketGenerationPreservesExactIncarnation(t *testing.T) {
	// Nanosecond-sized generation values must not pass through float64. These
	// adjacent synthetic IDs round to the same float but name different buckets.
	parse := func(generation string) int64 {
		t.Helper()
		raw := fmt.Sprintf(`[{"name":"example-test-bucket","location":"US-CENTRAL1","generation":%s,"metageneration":1,"creation_time":"2026-09-09T12:05:00+0000"}]`, generation)
		state, exists, err := parseBucketState([]byte(raw), "example-test-bucket")
		if err != nil || !exists {
			t.Fatalf("bucket observation: %v", err)
		}
		return state.Generation
	}
	if parse("1700000000000000001") != 1700000000000000001 || parse("1700000000000000002") != 1700000000000000002 || parse(`"1700000000000000001"`) != 1700000000000000001 {
		t.Fatal("bucket incarnation was rounded or lost")
	}
}

func TestBucketGenerationRejectsUnusableIdentity(t *testing.T) {
	for _, value := range []string{"0", "-1", "1.5", "1e3", `"01"`, `"+1"`, `""`, "null", "9223372036854775808"} {
		raw := fmt.Sprintf(`[{"name":"example-test-bucket","location":"US-CENTRAL1","generation":%s,"metageneration":1,"creation_time":"2026-09-09T12:05:00+0000"}]`, value)
		if _, _, err := parseBucketState([]byte(raw), "example-test-bucket"); err == nil {
			t.Fatalf("unusable generation admitted: %s", value)
		}
	}
	raw := `[{"name":"example-test-bucket","location":"US-CENTRAL1","metageneration":1,"creation_time":"2026-09-09T12:05:00+0000"}]`
	if _, _, err := parseBucketState([]byte(raw), "example-test-bucket"); err == nil {
		t.Fatal("missing generation admitted")
	}
}

func TestBucketGenerationReadProjectionAcceptsOnlyDeclaredFields(t *testing.T) {
	var buckets []bucketWire
	if err := decodeStrictJSON([]byte(`[{"name":"example-test-bucket","location":"US-CENTRAL1","generation":1700000000000000001}]`), &buckets); err != nil {
		t.Fatal(err)
	}
	if len(buckets) != 1 || string(buckets[0].Generation) != "1700000000000000001" {
		t.Fatal("read projection lost generation")
	}
	if err := decodeStrictJSON([]byte(`[{"name":"example-test-bucket","location":"US-CENTRAL1","generation":1,"generation":2}]`), &buckets); err == nil {
		t.Fatal("duplicate generation accepted")
	}
	var regions []regionWire
	if err := decodeStrictJSON([]byte(`[{"name":"us-central1","status":"UP","generation":1}]`), &regions); err == nil {
		t.Fatal("bucket generation accepted in unrelated projection")
	}
}
