// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"testing"
)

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
