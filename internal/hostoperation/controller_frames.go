// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
)

const maxControllerFrame = 64 << 10

var errControllerChannel = errors.New("controller channel unavailable or invalid; preserve claim and investigate")

// ControllerFrame carries public review data or a signed controller document.
// Private host material must never be placed in Document. Document is encoded
// as bytes to preserve the exact canonical bytes covered by the signature.
type ControllerFrame struct {
	Kind      string `json:"kind"`
	Document  []byte `json:"document"`
	Signature []byte `json:"signature"`
}

func readControllerFrame(input io.Reader) (ControllerFrame, error) {
	var size [4]byte
	if _, err := io.ReadFull(input, size[:]); err != nil {
		return ControllerFrame{}, errControllerChannel
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > maxControllerFrame {
		return ControllerFrame{}, errControllerChannel
	}
	raw := make([]byte, int(n))
	if _, err := io.ReadFull(input, raw); err != nil {
		return ControllerFrame{}, errControllerChannel
	}
	var frame ControllerFrame
	if json.Unmarshal(raw, &frame) != nil {
		return ControllerFrame{}, errControllerChannel
	}
	canonical, err := json.Marshal(frame)
	if err != nil || !bytes.Equal(raw, canonical) || frame.Kind == "" || len(frame.Document) == 0 {
		return ControllerFrame{}, errControllerChannel
	}
	return frame, nil
}
func writeControllerFrame(output io.Writer, kind string, value any) error {
	document, err := json.Marshal(value)
	if err != nil {
		return errControllerChannel
	}
	raw, err := json.Marshal(ControllerFrame{Kind: kind, Document: document})
	if err != nil || len(raw) == 0 || len(raw) > maxControllerFrame {
		return errControllerChannel
	}
	framed := make([]byte, 4+len(raw))
	binary.BigEndian.PutUint32(framed[:4], uint32(len(raw)))
	copy(framed[4:], raw)
	n, err := output.Write(framed)
	if err != nil || n != len(framed) {
		return errControllerChannel
	}
	return nil
}
