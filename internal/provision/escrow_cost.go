// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

// InitialEscrowVersionReplicas derives the minimum for one initial version of
// every reviewed recovery secret in every configured replica location. Charge
// this capacity throughout the forecast interval; later versions, retries and
// retained disabled versions require larger explicit forecasts. This is not a
// usage limit, a complete Secret Manager estimate or mutation authority.
func (p Plan) InitialEscrowVersionReplicas(at time.Time) (int64, error) {
	r, err := p.Review(at)
	if err != nil || r.Validity != "current" {
		return 0, rejected("escrow cost requires current reviewed configuration")
	}
	var wire planWire
	if json.Unmarshal(p.encoded, &wire) != nil || len(wire.Escrow) == 0 {
		return 0, rejected("escrow cost configuration unavailable")
	}
	// Compile and Parse render this escrow from the validated manifest and
	// bind its exact bytes into the sealed plan. Review above checks that seal
	// and the current window; counting replicas needs no new manifest render.
	var escrow struct {
		Secrets            []host.EscrowSecret `json:"secrets"`
		ReplicationRegions []string            `json:"replicationRegions"`
	}
	digest := sha256.Sum256(wire.Escrow)
	if json.Unmarshal(wire.Escrow, &escrow) != nil || hex.EncodeToString(digest[:]) != wire.EscrowSHA256 {
		return 0, rejected("escrow cost differs from reviewed configuration")
	}
	secrets, regions := int64(len(escrow.Secrets)), int64(len(escrow.ReplicationRegions))
	if secrets == 0 || regions == 0 || secrets > math.MaxInt64/regions {
		return 0, rejected("escrow cost replica count unavailable")
	}
	return secrets * regions, nil
}

// InitialDeploymentVersionReplicas includes recovery escrow, the application CA
// and every application credential sink. It is a minimum of one initial version
// per configured location, not an inventory of retained or rotated versions.
func (p Plan) InitialDeploymentVersionReplicas(at time.Time) (int64, error) {
	fail := func() (int64, error) {
		return 0, rejected("deployment secret cost requires every reviewed secret replica")
	}
	escrow, err := p.EscrowRequests(at)
	if err != nil {
		return fail()
	}
	access, err := p.AccessRequests(at)
	if err != nil {
		return fail()
	}
	seen := map[string]bool{}
	var total int64
	for _, group := range [][]ResourceCreationRequest{escrow, access} {
		count := 0
		for _, r := range group {
			if r.Collection != "secrets" {
				continue
			}
			var body EscrowSecretBody
			if json.Unmarshal(r.Body, &body) != nil || body.SecretID == "" || seen[body.SecretID] {
				return fail()
			}
			seen[body.SecretID] = true
			regions := map[string]bool{}
			for _, replica := range body.Secret.Replication.UserManaged.Replicas {
				if replica.Location == "" || regions[replica.Location] || total == math.MaxInt64 {
					return fail()
				}
				regions[replica.Location] = true
				total++
			}
			if len(regions) == 0 {
				return fail()
			}
			count++
		}
		if count == 0 {
			return fail()
		}
	}
	return total, nil
}
