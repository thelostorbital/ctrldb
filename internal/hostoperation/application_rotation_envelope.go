// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"time"
)

const applicationRotationEnvelopeDomain = "CtrlDB Host Application Rotation Request V1\n"
const MaxApplicationRotationEnvelopeBytes = MaxApplicationRotationRequestBytes + 1024

// ApplicationRotationEnvelope authenticates one reviewed owner observation with the
// controller key enrolled during original provisioning. It carries no public
// key: the host reads that key from its pinned, original enrollment. Signature
// verification alone does not establish current cloud ownership or rotation safety.
type ApplicationRotationEnvelope struct {
	Schema    string          `json:"schema"`
	Request   json.RawMessage `json:"request"`
	Signature []byte          `json:"signature"`
}

// ApplicationRotationSigningBytes are domain separated so a signature for another
// controller protocol cannot be replayed as a rotation command.
func ApplicationRotationSigningBytes(request []byte) []byte {
	result := make([]byte, 0, len(applicationRotationEnvelopeDomain)+len(request))
	result = append(result, applicationRotationEnvelopeDomain...)
	return append(result, request...)
}

// VerifyApplicationRotationEnvelope accepts only canonical, fresh request bytes signed
// by the original enrolled controller key. No host or cloud effect follows.
func VerifyApplicationRotationEnvelope(root *os.Root, pin string, raw []byte, now time.Time) (ParsedApplicationRotationRequest, error) {
	fail := func() (ParsedApplicationRotationRequest, error) {
		return ParsedApplicationRotationRequest{}, ErrApplicationRotationRequest
	}
	if root == nil || !hashPattern.MatchString(pin) || len(raw) == 0 || len(raw) > MaxApplicationRotationEnvelopeBytes {
		return fail()
	}
	var envelope ApplicationRotationEnvelope
	if json.Unmarshal(raw, &envelope) != nil || envelope.Schema != "HostApplicationRotationEnvelopeV1" || len(envelope.Signature) != ed25519.SignatureSize {
		return fail()
	}
	canonical, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(raw, canonical) {
		return fail()
	}
	key, err := readEnrollmentFile(root, "controller-session.pub", ed25519.PublicKeySize)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return fail()
	}
	sum := sha256.Sum256(key)
	if hex.EncodeToString(sum[:]) != pin || !ed25519.Verify(ed25519.PublicKey(key), ApplicationRotationSigningBytes(envelope.Request), envelope.Signature) {
		return fail()
	}
	request, err := ParseApplicationRotationRequest(envelope.Request, now)
	if err != nil {
		return fail()
	}
	return request, nil
}
