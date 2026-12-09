// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
)

var errEscrowSinks = errors.New("escrow destination metadata unavailable, changed or unsupported")

// EscrowSinkIdentity must originate in separately authenticated creation or
// adoption evidence. A matching name and creation time do not prove ownership
// or authorize deletion; Secret Manager supplies no immutable incarnation ID.
type EscrowSinkIdentity struct {
	Key       string    `json:"key"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"createdAt"`
}

type escrowSinkMetadata struct {
	Identity            EscrowSinkIdentity `json:"identity"`
	Etag                string             `json:"etag"`
	ConfigurationSHA256 string             `json:"configurationSHA256"`
}

// EscrowSinkObservation verifies configuration only. It does not certify IAM,
// audit coverage, payloads, ownership, recovery, or permission to write secrets.
type EscrowSinkObservation struct {
	data                                 []byte
	digest, account, configurationSHA256 string
	observedAt, validUntil               time.Time
}

func (o EscrowSinkObservation) JSON() []byte   { return bytes.Clone(o.data) }
func (o EscrowSinkObservation) SHA256() string { return o.digest }
func (o EscrowSinkObservation) Matches(account string, desired host.EscrowConfiguration, now time.Time) bool {
	return len(o.data) > 0 && backupHash(o.data) == o.digest && account == o.account && desired.SHA256() != "" && desired.SHA256() == o.configurationSHA256 && !now.IsZero() && !now.Before(o.observedAt) && now.Before(o.validUntil)
}

// ObserveEscrowSinks reads full secret metadata twice, without accessing any
// version payload. Full JSON intentionally rejects unknown provider fields,
// expiration, rotation, topics, aliases, annotations and unmanaged encryption.
func (client *ReadClient) ObserveEscrowSinks(ctx context.Context, account string, c config.ProvisioningConfiguration, expected []EscrowSinkIdentity) (EscrowSinkObservation, error) {
	if client == nil || client.boundary == nil || client.clock == nil || client.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !accountPattern.MatchString(account) {
		return EscrowSinkObservation{}, errEscrowSinks
	}
	desired, err := host.RenderProvisionedEscrow(c)
	if err != nil || len(expected) != 4 {
		return EscrowSinkObservation{}, errEscrowSinks
	}
	started := client.clock().UTC()
	if started.IsZero() {
		return EscrowSinkObservation{}, errEscrowSinks
	}
	claims := map[string]EscrowSinkIdentity{}
	for _, claim := range expected {
		if _, exists := claims[claim.Key]; exists || claim.CreatedAt.IsZero() || claim.CreatedAt.Location() != time.UTC || claim.CreatedAt.After(started) {
			return EscrowSinkObservation{}, errEscrowSinks
		}
		claims[claim.Key] = claim
	}
	for _, target := range desired.Secrets() {
		claim, ok := claims[target.Key]
		if !ok || claim.Name != target.Name {
			return EscrowSinkObservation{}, errEscrowSinks
		}
	}
	ctx, cancel := context.WithTimeout(withFreshReads(ctx), client.evidenceTTL)
	defer cancel()
	common, err := client.readIdentity(ctx, commandContext{account: account, project: c.Project()})
	if err != nil {
		return EscrowSinkObservation{}, err
	}
	observations := make([]escrowSinkMetadata, 4)
	for round := 0; round < 2; round++ {
		for i, target := range desired.Secrets() {
			if ctx.Err() != nil {
				return EscrowSinkObservation{}, errEscrowSinks
			}
			name := strings.TrimPrefix(target.Name, "projects/"+c.Project()+"/secrets/")
			raw, err := client.readEscrowSecretMetadata(ctx, common, name)
			if err != nil {
				return EscrowSinkObservation{}, err
			}
			parsed, err := parseEscrowSink(raw, claims[target.Key], common.projectNumber, c.Environment(), desired.ReplicationRegions())
			if err != nil || (round > 0 && parsed != observations[i]) {
				return EscrowSinkObservation{}, errEscrowSinks
			}
			observations[i] = parsed
		}
	}
	until := started.Add(client.evidenceTTL)
	now := client.clock().UTC()
	if ctx.Err() != nil || now.Before(started) || !now.Before(until) {
		return EscrowSinkObservation{}, errEscrowSinks
	}
	data, err := json.Marshal(struct {
		Schema, Account, ConfigurationSHA256 string
		ObservedAt, ValidUntil               time.Time
		Secrets                              []escrowSinkMetadata
		IAMVerified, OwnershipVerified       bool
	}{"EscrowSinkMetadataV1", account, desired.SHA256(), started, until, observations, false, false})
	if err != nil {
		return EscrowSinkObservation{}, errEscrowSinks
	}
	return EscrowSinkObservation{data, backupHash(data), account, desired.SHA256(), started, until}, nil
}

func parseEscrowSink(raw []byte, expected EscrowSinkIdentity, number, environment string, regions []string) (escrowSinkMetadata, error) {
	return parseHostSecretSink(raw, expected, number, environment, "escrow", regions)
}

// activeSecretWithoutState removes Secret Manager's output-only top-level
// secret state only when it reports an active secret ("STATE_ACTIVE", or 1
// under enum-encoding=int); any other value is unsupported. Metadata that
// predates the field is returned unchanged.
func activeSecretWithoutState(raw []byte) ([]byte, bool) {
	var fields map[string]json.RawMessage
	if decodeVersionJSON(raw, &fields) != nil || fields == nil {
		return nil, false
	}
	state, ok := fields["state"]
	if !ok {
		return raw, true
	}
	switch string(bytes.TrimSpace(state)) {
	case `"STATE_ACTIVE"`, "1":
	default:
		return nil, false
	}
	delete(fields, "state")
	stripped, err := json.Marshal(fields)
	return stripped, err == nil
}

// parseHostSecretSink checks one host-written secret's metadata: original
// name and creation time, exact labels for the purpose, and residency.
func parseHostSecretSink(raw []byte, expected EscrowSinkIdentity, number, environment, purpose string, regions []string) (escrowSinkMetadata, error) {
	var wire struct {
		Name        string            `json:"name"`
		Created     time.Time         `json:"createTime"`
		Etag        string            `json:"etag"`
		Labels      map[string]string `json:"labels"`
		Replication struct {
			UserManaged struct {
				Replicas []struct {
					Location string `json:"location"`
				} `json:"replicas"`
			} `json:"userManaged"`
		} `json:"replication"`
	}
	raw, active := activeSecretWithoutState(raw)
	if !active || !backupAuditExactJSON(raw, "name createTime etag labels managed-by environment purpose replication userManaged replicas location") || decodeNetworkProviderJSON(raw, &wire) != nil {
		return escrowSinkMetadata{}, errEscrowSinks
	}
	pieces := strings.Split(expected.Name, "/")
	if len(pieces) != 4 || pieces[0] != "projects" || pieces[2] != "secrets" || pieces[3] == "" || !iamUniqueIDPattern.MatchString(number) {
		return escrowSinkMetadata{}, errEscrowSinks
	}
	if wire.Name != "projects/"+number+"/secrets/"+pieces[3] || expected.CreatedAt.IsZero() || !wire.Created.Equal(expected.CreatedAt) || wire.Created.Location() != time.UTC || len(wire.Etag) < 3 || len(wire.Etag) > 256 || wire.Etag[0] != '"' || wire.Etag[len(wire.Etag)-1] != '"' || strings.ContainsAny(wire.Etag, "\r\n\t") {
		return escrowSinkMetadata{}, errEscrowSinks
	}
	if len(wire.Labels) != 3 || wire.Labels["managed-by"] != "ctrldb" || wire.Labels["environment"] != environment || wire.Labels["purpose"] != purpose {
		return escrowSinkMetadata{}, errEscrowSinks
	}
	actual := []string{}
	for _, replica := range wire.Replication.UserManaged.Replicas {
		actual = append(actual, replica.Location)
	}
	desired := append([]string(nil), regions...)
	slices.Sort(actual)
	slices.Sort(desired)
	if len(desired) == 0 || !slices.Equal(actual, desired) {
		return escrowSinkMetadata{}, errEscrowSinks
	}
	for i, region := range actual {
		if region == "" || (i > 0 && actual[i-1] == region) {
			return escrowSinkMetadata{}, errEscrowSinks
		}
	}
	canonical, err := json.Marshal(wire)
	if err != nil {
		return escrowSinkMetadata{}, errEscrowSinks
	}
	return escrowSinkMetadata{expected, wire.Etag, backupHash(canonical)}, nil
}
