// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostinstall

import (
	"bytes"
	"testing"
)

func TestInstalledPayloadReadBounds(t *testing.T) {
	const limit = 1 << 20
	for _, tc := range []struct {
		name   string
		size   int
		accept bool
	}{
		{"empty", 0, false},
		{"single byte", 1, true},
		{"at limit", limit, true},
		{"over limit", limit + 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := testRoot(t)
			want := bytes.Repeat([]byte{0xa5}, tc.size)
			if err := root.WriteFile("payload", want, 0640); err != nil {
				t.Fatal(err)
			}
			got, err := readRegular(root, "payload", limit, 0640)
			if !tc.accept {
				if err == nil {
					t.Fatal("out-of-bounds payload accepted")
				}
				return
			}
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("bounded payload read failed: %v", err)
			}
		})
	}
}
