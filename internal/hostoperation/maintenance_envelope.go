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

	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

const maintenanceEnvelopeDomain = "CtrlDB Host VM Maintenance Request V1\n"
const MaxMaintenanceEnvelopeBytes = vmmaintenance.MaxReviewBytes + (129 << 10)

// MaintenanceEnvelope authenticates one reviewed owner observation with the
// controller key enrolled during original provisioning. It carries no public
// key: the host reads that key from its pinned, original enrollment. Signature
// verification alone does not establish current cloud ownership or stop safety.
type MaintenanceEnvelope struct {
	Schema    string          `json:"schema"`
	Request   json.RawMessage `json:"request"`
	Signature []byte          `json:"signature"`
}

// MaintenanceSigningBytes are domain separated so a signature for another
// controller protocol cannot be replayed as a maintenance command.
func MaintenanceSigningBytes(request []byte) []byte {
	result := make([]byte, 0, len(maintenanceEnvelopeDomain)+len(request))
	result = append(result, maintenanceEnvelopeDomain...)
	return append(result, request...)
}

// VerifyMaintenanceEnvelope accepts only canonical, fresh request bytes signed
// by the original enrolled controller key. No host or cloud effect follows.
func VerifyMaintenanceEnvelope(root *os.Root, pin string, raw []byte, now time.Time) (ParsedMaintenanceRequest, error) {
	fail := func() (ParsedMaintenanceRequest, error) { return ParsedMaintenanceRequest{}, ErrMaintenanceRequest }
	if root == nil || !hashPattern.MatchString(pin) || len(raw) == 0 || len(raw) > MaxMaintenanceEnvelopeBytes {
		return fail()
	}
	var envelope MaintenanceEnvelope
	if json.Unmarshal(raw, &envelope) != nil || envelope.Schema != "HostVMMaintenanceEnvelopeV1" || len(envelope.Signature) != ed25519.SignatureSize {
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
	if hex.EncodeToString(sum[:]) != pin || !ed25519.Verify(ed25519.PublicKey(key), MaintenanceSigningBytes(envelope.Request), envelope.Signature) {
		return fail()
	}
	request, err := ParseMaintenanceRequest(envelope.Request, now)
	if err != nil {
		return fail()
	}
	return request, nil
}
