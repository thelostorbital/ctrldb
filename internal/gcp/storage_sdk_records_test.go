// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"fmt"
	"testing"
	"time"
)

func TestSDKRecordReadsAdmitOnlyClosedCurrentQueries(t *testing.T) {
	common := []string{"--account=operator@example.com", "--project=example-project", "--quiet", "--verbosity=error"}
	for _, mode := range []string{"get", "list"} {
		args := []string{"storage", "objects", "list", "gs://example-project-audit/operations/example/record.json", "--format=" + objectDescribeProjection}
		if mode == "list" {
			args = []string{"storage", "objects", "list", "gs://example-project-audit", "--filter=name~^operations/example/", "--format=" + objectNameProjection}
		}
		args = append(args, common...)
		target, err := parseSDKRecordReadTarget(args)
		if err != nil || target.Mode != mode || target.Bucket != "example-project-audit" {
			t.Fatal(target, err)
		}
		for _, fault := range []string{"foreign URL", "unknown flag", "duplicate flag", "wrong format", "unbounded prefix"} {
			t.Run(mode+"/"+fault, func(t *testing.T) {
				candidate := append([]string(nil), args...)
				switch fault {
				case "foreign URL":
					candidate[3] = "https://example.invalid/object"
				case "unknown flag":
					candidate = append(candidate, "--all-versions")
				case "duplicate flag":
					candidate[len(candidate)-1] = candidate[len(candidate)-2]
				case "wrong format":
					candidate[4] = "--format=json"
				case "unbounded prefix":
					if mode == "get" {
						candidate[3] = "gs://example-project-audit"
					} else {
						candidate[4] = "--filter=name~^"
					}
				}
				if _, err := parseSDKRecordReadTarget(candidate); err == nil {
					t.Fatal("expanded record reader accepted")
				}
			})
		}
	}
}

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
