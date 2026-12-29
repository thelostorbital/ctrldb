// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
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
	// received is when the controller read this frame off the stream. It is
	// local evidence only and never encoded.
	received time.Time
}

// ObservationTime is the time against which a host observation in this frame
// is judged fresh: when the frame arrived if that is known and not after now,
// otherwise now. The controller reads host frames only between ownership
// steps, so a report can wait in the queue while a slow provider renewal
// runs; it was as fresh as it was on arrival (live attempt 174: a backup
// observation queued 30 s behind a 17 s lock renewal was refused as stale).
// Ownership, admission and deadline checks still use the processing time.
func (f ControllerFrame) ObservationTime(now time.Time) time.Time {
	if f.received.IsZero() || f.received.After(now) {
		return now
	}
	return f.received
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
	frame.received = walltime.Now()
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
