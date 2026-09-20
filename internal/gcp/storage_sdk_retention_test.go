// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import "testing"

func retentionSDKArguments(action string) []string {
	flag := "--retention-period=31536000s"
	if action == "lock" {
		flag = "--lock-retention-period"
	}
	return []string{"storage", "buckets", "update", "gs://example-project-audit", flag, "--if-metageneration-match=7", "--account=operator@example.com", "--project=example-project", "--quiet", "--verbosity=error"}
}

func TestSDKRetentionAdmitsOnlyConditionalFixedOperations(t *testing.T) {
	for _, action := range []string{"configure", "lock"} {
		args := retentionSDKArguments(action)
		target, err := parseSDKRetentionTarget(args)
		if err != nil || target.Action != action || target.Metageneration != 7 {
			t.Fatal(target, err)
		}
		for _, fault := range []string{"missing precondition", "zero", "negative", "noncanonical", "wrong duration", "extra flag", "duplicate", "foreign endpoint", "unknown operation"} {
			t.Run(action+"/"+fault, func(t *testing.T) {
				candidate := append([]string(nil), args...)
				switch fault {
				case "missing precondition":
					candidate = append(candidate[:5], candidate[6:]...)
				case "zero":
					candidate[5] = "--if-metageneration-match=0"
				case "negative":
					candidate[5] = "--if-metageneration-match=-1"
				case "noncanonical":
					candidate[5] = "--if-metageneration-match=07"
				case "wrong duration":
					candidate[4] = "--retention-period=1s"
				case "extra flag":
					candidate = append(candidate, "--clear-soft-delete")
				case "duplicate":
					candidate[9] = candidate[5]
				case "foreign endpoint":
					candidate[3] = "https://example.invalid/audit"
				case "unknown operation":
					candidate[4] = "--lock-retention-period=unexpected"
				}
				if _, err := parseSDKRetentionTarget(candidate); err == nil {
					t.Fatal("expanded SDK operation admitted")
				}
			})
		}
	}
}
