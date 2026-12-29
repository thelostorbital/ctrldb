// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import "testing"

func TestMongoKernelCompatibilityAndCanonicalRelease(t *testing.T) {
	for _, release := range []string{"5.15.0-1100-gcp\n", "6.8.0-1030-gcp\n", "6.18.99\n", "7.0.14\n", "7.1.0-generic\n"} {
		got, err := checkMongoKernelRelease([]byte(release))
		if err != nil || got != release[:len(release)-1] {
			t.Fatalf("documented range rejected: %q %v", release, err)
		}
	}
	for _, release := range []string{"", "6.19.0\n", "6.20.0\n", "7.0.0-1011-gcp\n", "7.0.13\n", "7.0.14-rc1\n", "06.8.0\n", "6.08.0\n", "7.0.0014\n", "3.10.0\n", "6.8\n", "6.8.0", "6.8.0\n\n", "6.8.0\r\n", " 6.8.0\n", "6.8.0\x00\n", "6.8.0-foreign suffix\n"} {
		if _, err := checkMongoKernelRelease([]byte(release)); err == nil {
			t.Fatalf("unsafe or ambiguous kernel accepted: %q", release)
		}
	}
}
