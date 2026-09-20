// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"time"
)

type ScriptResult struct {
	Schema            string `json:"schema"`
	Script            string `json:"script"`
	OK                bool   `json:"ok"`
	MutationAttempted bool   `json:"mutationAttempted"`
	Outcome           string `json:"outcome"`
	Reason            string `json:"reason,omitempty"`
}

var reasonCodes = map[string]int{
	"approval_expired_or_invalid": 10, "unexpected_parameter": 10, "invalid_identity": 10,
	"invalid_member_dns": 10, "invalid_secret_input": 10, "unexpected_replica_identity": 10,
	"unexpected_member_status": 10, "replica_already_initialized": 12, "replica_state_unknown": 12,
	"initiation_unverified": 11, "primary_observation_failed": 11, "replica_identity_changed": 11,
	"primary_timeout": 11, "root_creation_unverified": 11, "root_authentication_unverified": 11,
	"root_identity_unverified": 11, "root_authentication_failed": 10,
	"pbm_identity_already_exists_or_unknown": 12, "pbm_role_unverified": 11, "pbm_user_unverified": 11,
	"pbm_role_identity_unverified": 11, "pbm_authentication_unverified": 11, "pbm_identity_unverified": 11,
	"pbm_collection_unverified": 11, "pbm_index_unverified": 11, "pbm_indexes_unverified": 11,
	"runtime_failure": 1,
}

func parseResult(data []byte, id string, exitCode int) (ScriptResult, error) {
	if len(data) > 4096 {
		return ScriptResult{}, errors.New("host script result exceeds limit")
	}
	var result ScriptResult
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&result); err != nil {
		return ScriptResult{}, errors.New("invalid host script result")
	}
	canonical, err := json.Marshal(result)
	if err != nil || !bytes.Equal(bytes.TrimSpace(data), canonical) || result.Schema != "HostScriptResultV1" || result.Script != id {
		return ScriptResult{}, errors.New("noncanonical or foreign host script result")
	}
	if result.OK {
		if exitCode != 0 || !result.MutationAttempted || result.Outcome != "verified" || result.Reason != "" {
			return ScriptResult{}, errors.New("contradictory host script success")
		}
	} else {
		if (exitCode != 1 && exitCode != 10 && exitCode != 11 && exitCode != 12) || reasonCodes[result.Reason] != exitCode || (exitCode == 11 && !result.MutationAttempted) || (exitCode == 12 && result.MutationAttempted) || (result.MutationAttempted && result.Outcome != "requires_investigation") || (!result.MutationAttempted && result.Outcome != "refused") {
			return ScriptResult{}, errors.New("contradictory or unsafe host script failure")
		}
	}
	return result, nil
}

// RecordResult durably records a script observation, including after approval
// expiry. It does not assert process/container quiescence or release the claim.
// A successful script result alone must never allow another host mutation.
func (a Attempt) RecordResult(ctx context.Context, data []byte, exitCode int, now time.Time) error {
	if a.owner == nil || a.consumed == nil {
		return errors.New("missing host execution attempt")
	}
	result, err := parseResult(data, a.script.ID(), exitCode)
	if err != nil {
		return err
	}
	c := a.owner
	c.mu.Lock()
	defer c.mu.Unlock()
	if !*a.consumed || now.IsZero() || now.Before(c.record.CreatedAt) {
		return errors.New("host attempt was not dispatched")
	}
	if err := c.checkOwnership(ctx); err != nil {
		return err
	}
	record := struct {
		Schema                     string       `json:"schema"`
		ClaimSHA256                string       `json:"claimSHA256"`
		ExitCode                   int          `json:"exitCode"`
		ObservedAt                 time.Time    `json:"observedAt"`
		ProviderQuiescenceVerified bool         `json:"providerQuiescenceVerified"`
		Result                     ScriptResult `json:"result"`
	}{"HostScriptObservationV1", a.claimDigest, exitCode, now.UTC(), false, result}
	encoded, err := json.Marshal(record)
	if err != nil {
		return errors.New("host observation encoding failed")
	}
	name := "operation-" + c.record.Request.OperationID + "-" + a.script.ID() + ".result.json"
	file, err := c.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errors.New("host observation exists or cannot be created")
	}
	defer func() { _ = file.Close() }()
	n, err := file.Write(encoded)
	if err != nil || n != len(encoded) {
		return errors.New("host observation write incomplete")
	}
	if err := file.Sync(); err != nil {
		return errors.New("host observation durability unknown")
	}
	return syncRoot(c.root)
}
