// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostsystemd

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"testing"

	"github.com/godbus/dbus/v5"
)

// NewConn uses the generic transport decoder. A peer disconnect during the
// header padding must return an error, never panic in its reader goroutine.
func TestDBusDecoderRejectsTruncatedHeaderPadding(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		t.Run(fmt.Sprint(order), func(t *testing.T) {
			msg := &dbus.Message{Type: dbus.TypeMethodCall, Headers: map[dbus.HeaderField]dbus.Variant{
				dbus.FieldPath:   dbus.MakeVariant(dbus.ObjectPath("/x")),
				dbus.FieldMember: dbus.MakeVariant("Run"),
			}}
			var encoded bytes.Buffer
			if err := msg.EncodeTo(&encoded, order); err != nil {
				t.Fatal(err)
			}
			wire := encoded.Bytes()
			headerEnd := 16 + int(order.Uint32(wire[12:16]))
			bodyStart := (headerEnd + 7) &^ 7
			if headerEnd >= bodyStart {
				t.Fatal("fixture has no header padding")
			}
			if _, err := dbus.DecodeMessage(bytes.NewReader(wire)); err != nil {
				t.Fatal(err)
			}
			for end := headerEnd; end < bodyStart; end++ {
				t.Run(fmt.Sprint(end), func(t *testing.T) {
					defer func() {
						if p := recover(); p != nil {
							t.Fatalf("decoder panicked on disconnect: %v", p)
						}
					}()
					if _, err := dbus.DecodeMessage(bytes.NewReader(wire[:end])); err == nil {
						t.Fatal("truncated padding accepted")
					}
					reader := io.MultiReader(bytes.NewReader(wire[:end]), closedDBusReader{})
					if _, err := dbus.DecodeMessage(reader); err != io.ErrClosedPipe {
						t.Fatalf("closed pipe error = %v", err)
					}
				})
			}
		})
	}
}

type closedDBusReader struct{}

func (closedDBusReader) Read([]byte) (int, error) { return 0, io.ErrClosedPipe }
