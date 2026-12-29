// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"errors"
	"fmt"
	"io"
)

// Preserve original provider bytes across the controller boundary, including
// when the provider could not persist its journal. They are investigation
// evidence only, never proof of ownership or permission to repeat the write.
// Do not unwrap the provider error: its message may contain sensitive data.
func preserveDeploymentResponse(safe, cause error) error {
	var evidence interface{ OriginalResponse() []byte }
	if !errors.As(cause, &evidence) {
		return safe
	}
	return &deploymentResponseError{safe: safe, response: bytes.Clone(evidence.OriginalResponse())}
}

type deploymentResponseError struct {
	safe     error
	response []byte
}

func (e *deploymentResponseError) Error() string            { return e.safe.Error() }
func (e *deploymentResponseError) Unwrap() error            { return e.safe }
func (e *deploymentResponseError) OriginalResponse() []byte { return bytes.Clone(e.response) }

// Even debug formatting must not dump response bytes from private fields.
func (e *deploymentResponseError) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, e.Error()) }
