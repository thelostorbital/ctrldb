// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"fmt"
	"testing"
)

// The first two cases reproduce the identifier-free projection observed from
// SDK 560's GA policy-intelligence command against existing GCP resources.
func TestTroubleshooterV3RequiresConsistentCombinedDecision(t *testing.T) {
	for _, tc := range []struct {
		overall, allow, deny string
		want                 IAMDecision
		reject               bool
	}{
		{"CAN_ACCESS", "GRANTED", "NOT_DENIED", IAMDecisionGranted, false},
		{"CANNOT_ACCESS", "NOT_GRANTED", "NOT_DENIED", IAMDecisionNotGranted, false},
		{"CANNOT_ACCESS", "GRANTED", "DENIED", IAMDecisionNotGranted, false},
		{"CAN_ACCESS", "GRANTED", "DENIED", "", true},
		{"CAN_ACCESS", "NOT_GRANTED", "NOT_DENIED", "", true},
		{"CAN_ACCESS", "GRANTED", "UNKNOWN_INFO", "", true},
		{"CAN_ACCESS", "UNKNOWN_INFO", "NOT_DENIED", "", true},
		{"CANNOT_ACCESS", "GRANTED", "NOT_DENIED", "", true},
		{"UNKNOWN_INFO", "GRANTED", "UNKNOWN_INFO", IAMDecisionUnknownInfoDenied, false},
		{"UNKNOWN_CONDITIONAL", "UNKNOWN_CONDITIONAL", "NOT_DENIED", IAMDecisionUnknownConditional, false},
		{"FUTURE", "GRANTED", "NOT_DENIED", "", true},
		{"CAN_ACCESS", "FUTURE", "NOT_DENIED", "", true},
	} {
		t.Run(tc.overall+"/"+tc.allow+"/"+tc.deny, func(t *testing.T) {
			raw := fmt.Sprintf(`{"overallAccessState":%q,"allowPolicyExplanation":{"allowAccessState":%q},"denyPolicyExplanation":{"denyAccessState":%q}}`, tc.overall, "ALLOW_ACCESS_STATE_"+tc.allow, "DENY_ACCESS_STATE_"+tc.deny)
			got, err := iamParseTroubleshoot([]byte(raw))
			if (err != nil) != tc.reject || got != tc.want {
				t.Fatalf("got=%s err=%v", got, err)
			}
		})
	}
	for _, raw := range []string{
		`{"access":"GRANTED","errors":[]}`,
		`{"overallAccessState":"CAN_ACCESS"}`,
		`{"overallAccessState":"CAN_ACCESS","allowPolicyExplanation":{"allowAccessState":"ALLOW_ACCESS_STATE_GRANTED"}}`,
		`{"overallAccessState":"CAN_ACCESS","overallAccessState":"CANNOT_ACCESS"}`,
		`{"overallAccessState":"CAN_ACCESS","allowPolicyExplanation":{"allowAccessState":"ALLOW_ACCESS_STATE_GRANTED"},"denyPolicyExplanation":{"denyAccessState":"DENY_ACCESS_STATE_NOT_DENIED"},"errors":[{}]}`,
	} {
		if _, err := iamParseTroubleshoot([]byte(raw)); err == nil {
			t.Fatalf("malformed or incomplete response admitted: %s", raw)
		}
	}
}
