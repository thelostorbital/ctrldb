// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"fmt"
	"testing"
	"time"
)

func TestSDKObjectMetadataNormalizesProviderUTC(t *testing.T) {
	for _, timestamp := range []string{"2026-09-16T00:00:00.120000+00:00", "2026-09-16T00:00:00.12Z"} {
		raw := fmt.Sprintf(`[{"bucket":"example-bucket","name":"record.json","generation":"9","metageneration":"1","size":"2","crc32c_hash":"AAAAAA==","timeCreated":%q}]`, timestamp)
		descriptor, exists, err := parseObjectDescriptor([]byte(raw), "example-bucket", "record.json")
		if err != nil || !exists || descriptor.TimeCreated.Location() != time.UTC || descriptor.TimeCreated.Format(time.RFC3339Nano) != "2026-09-16T00:00:00.12Z" {
			t.Fatal(descriptor, err)
		}
	}
	for _, timestamp := range []string{"2026-09-16T00:00:00+01:00", "2026-09-16T00:00:00", "invalid"} {
		raw := fmt.Sprintf(`[{"bucket":"example-bucket","name":"record.json","generation":"9","metageneration":1,"size":2,"crc32c_hash":"AAAAAA==","timeCreated":%q}]`, timestamp)
		if _, _, err := parseObjectDescriptor([]byte(raw), "example-bucket", "record.json"); err == nil {
			t.Fatal("invalid provider timestamp accepted")
		}
	}
}
