// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

var errDatabaseHealth = errors.New("enrolled database health prerequisites unverified")

// DatabaseHealthObservation reports independent health reads, not backup/PITR
// recoverability or service activation. False includes unavailable/unknown;
// provider diagnostics and credentials are deliberately omitted.
type DatabaseHealthObservation struct {
	Schema                string    `json:"schema"`
	AuthorizationSHA256   string    `json:"authorizationSHA256"`
	PrimaryAvailable      bool      `json:"primaryAvailable"`
	PBMAgentAvailable     bool      `json:"pbmAgentAvailable"`
	PBMStorageReachable   bool      `json:"pbmStorageReachable"`
	PBMStorageConfigured  bool      `json:"pbmStorageConfigured"`
	ObservedAt            time.Time `json:"observedAt"`
	EffectiveTLSExpiresAt time.Time `json:"effectiveTLSExpiresAt"`
}

// InspectEnrolledDatabaseHealth is a bounded read-only diagnostic using installed
// credentials. It verifies enrollment, signed files, release and original live
// resources before and after the database reads. It grants no standing service
// activation or metric-writing authority and performs no repairs.
func InspectEnrolledDatabaseHealth(ctx context.Context, root *os.Root, releaseKey []byte, version, pin string) (DatabaseHealthObservation, error) {
	fail := func() (DatabaseHealthObservation, error) { return DatabaseHealthObservation{}, errDatabaseHealth }
	if ctx == nil || ctx.Err() != nil || root == nil {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	before, err := InspectEnrolledBoot(ctx, root, releaseKey, version, pin)
	if err != nil {
		return fail()
	}
	proof, records, err := loadEnrolledBoot(root, pin, time.Now().UTC())
	if err != nil || proof.SHA256() != before.AuthorizationSHA256 {
		return fail()
	}
	config := proof.Configuration()
	desired, err := enrolledHealthStorage(proof, records)
	if err != nil {
		return fail()
	}
	var ca, agent []byte
	defer func() { clear(ca); clear(agent) }()
	for _, file := range config.Files {
		switch file.Path {
		case "tls/pbm/ca.pem":
			ca, err = readBootMaterial(root, file)
		case "secrets/pbm-agent.yaml":
			agent, err = readBootMaterial(root, file)
		default:
			continue
		}
		if err != nil {
			return fail()
		}
	}
	password, err := host.PBMCredentialFromAgentConfig(agent, config.ReplicaSet)
	if err != nil || len(ca) == 0 || proof.CheckConfigurationFiles(ctx, root) != nil || revalidateBootEnrollment(root, records) != nil {
		return fail()
	}
	id := hostmongo.Identity{ReplicaSet: config.ReplicaSet, MemberDNS: config.MemberDNS}
	result, err := readConfiguredDatabaseHealth(ctx, id, ca, password, desired, hostmongo.ObservePrimary, hostmongo.ObservePBM, hostmongo.ObservePBMStorage, time.Now)
	if err != nil {
		return fail()
	}
	after, err := InspectEnrolledBoot(ctx, root, releaseKey, version, pin)
	now := time.Now().UTC()
	if err != nil || revalidateBootEnrollment(root, records) != nil || ctx.Err() != nil {
		return fail()
	}
	return bindDatabaseHealth(before, after, result, now)
}

// The loader has already verified these exact enrollment records against the
// signed boot grant. Reconstruct desired configuration at enrollment time only;
// no historical admission or mutation authority escapes into this diagnostic.
func enrolledHealthStorage(proof *SignedBootAuthorization, records map[string]enrollmentFileRecord) (host.PBMStorageConfiguration, error) {
	if proof == nil {
		return host.PBMStorageConfiguration{}, errDatabaseHealth
	}
	var enrollment SessionEnrollmentReceipt
	if json.Unmarshal(records["controller-enrollment.result.json"].data, &enrollment) != nil {
		return host.PBMStorageConfiguration{}, errDatabaseHealth
	}
	input, err := ParseRunnerInput(records["operation-input.json"].data, enrollment.RecordedAt)
	if err != nil || input.configuration.Revision() != proof.Configuration().ManifestSHA256 {
		return host.PBMStorageConfiguration{}, errDatabaseHealth
	}
	desired, err := host.RenderProvisionedPBMStorage(input.configuration)
	if err != nil {
		return host.PBMStorageConfiguration{}, errDatabaseHealth
	}
	return desired, nil
}

func readConfiguredDatabaseHealth(ctx context.Context, id hostmongo.Identity, ca []byte, password host.Secret, desired host.PBMStorageConfiguration,
	primary func(context.Context, hostmongo.Identity, []byte, host.Secret) (hostmongo.PrimarySnapshot, error),
	pbm func(context.Context, hostmongo.Identity, []byte, host.Secret) (hostmongo.Snapshot, error),
	storage func(context.Context, hostmongo.Identity, []byte, host.Secret, host.PBMStorageConfiguration) (hostmongo.PBMStorageSnapshot, error),
	clock func() time.Time,
) (DatabaseHealthObservation, error) {
	if ctx == nil || ctx.Err() != nil || primary == nil || pbm == nil || storage == nil || clock == nil || !hashPattern.MatchString(desired.SHA256()) || !hashPattern.MatchString(desired.ManifestRevision()) {
		return DatabaseHealthObservation{}, errDatabaseHealth
	}
	before, beforeErr := storage(ctx, id, ca, password, desired)
	var primaryAt, agentAt time.Time
	result, err := readDatabaseHealth(ctx, id, ca, password,
		func(ctx context.Context, id hostmongo.Identity, ca []byte, secret host.Secret) (hostmongo.PrimarySnapshot, error) {
			value, err := primary(ctx, id, ca, secret)
			primaryAt = value.ObservedAt
			return value, err
		},
		func(ctx context.Context, id hostmongo.Identity, ca []byte, secret host.Secret) (hostmongo.Snapshot, error) {
			value, err := pbm(ctx, id, ca, secret)
			agentAt = value.ObservedAt
			return value, err
		})
	if err != nil {
		return DatabaseHealthObservation{}, errDatabaseHealth
	}
	after, afterErr := storage(ctx, id, ca, password, desired)
	now := clock().UTC()
	if ctx.Err() != nil || now.Before(result.ObservedAt) {
		return DatabaseHealthObservation{}, errDatabaseHealth
	}
	// Native reads verify exact configuration and indexes. Bind both reads to
	// the same document and epoch around the agent heartbeat, so reachable but
	// misconfigured storage (or a concurrent reconfiguration) is never healthy.
	objectID, idErr := hex.DecodeString(before.ConfigID)
	result.PBMStorageConfigured = beforeErr == nil && afterErr == nil && idErr == nil && len(objectID) == 12 && before.ConfigID != "000000000000000000000000" &&
		before.ConfigID == after.ConfigID && hashPattern.MatchString(before.DocumentSHA256) && before.DocumentSHA256 == after.DocumentSHA256 &&
		before.ConfigurationSHA256 == desired.SHA256() && after.ConfigurationSHA256 == desired.SHA256() &&
		before.ManifestSHA256 == desired.ManifestRevision() && after.ManifestSHA256 == desired.ManifestRevision() &&
		before.Epoch.Seconds != 0 && before.Epoch == after.Epoch &&
		!before.ObservedAt.IsZero() && before.ObservedAt.Location() == time.UTC && after.ObservedAt.Location() == time.UTC &&
		!result.ObservedAt.Before(before.ObservedAt) && !after.ObservedAt.Before(result.ObservedAt) && !now.Before(after.ObservedAt) && now.Sub(before.ObservedAt) <= 30*time.Second
	// The final configuration read consumes time too. It must not make earlier
	// primary/agent samples look new merely by advancing the report timestamp.
	result.PrimaryAvailable = result.PrimaryAvailable && databaseHealthFresh(primaryAt, now)
	result.PBMAgentAvailable = result.PBMAgentAvailable && databaseHealthFresh(agentAt, now)
	result.PBMStorageReachable = result.PBMStorageReachable && result.PBMAgentAvailable
	result.ObservedAt = now
	return result, nil
}

// Only attach a TLS deadline when the same signed configuration and certificate
// bracket the database probes. This is the earlier server/CA expiry verified by
// inspectBootTLS, not the short resource-observation freshness deadline.
func bindDatabaseHealth(before, after BootHostObservation, result DatabaseHealthObservation, now time.Time) (DatabaseHealthObservation, error) {
	fail := func() (DatabaseHealthObservation, error) { return DatabaseHealthObservation{}, errDatabaseHealth }
	if before.Schema != "HostBootPrerequisitesV1" || after.Schema != before.Schema || result.Schema != "HostDatabaseHealthV1" || !hashPattern.MatchString(before.AuthorizationSHA256) || after.AuthorizationSHA256 != before.AuthorizationSHA256 || !hashPattern.MatchString(before.CertificateSHA256) || after.CertificateSHA256 != before.CertificateSHA256 || result.AuthorizationSHA256 != "" {
		return fail()
	}
	expires := before.EffectiveTLSExpiresAt
	if expires.IsZero() || expires.Location() != time.UTC || !after.EffectiveTLSExpiresAt.Equal(expires) || now.IsZero() || now.Location() != time.UTC || !now.Before(expires) || before.ObservedAt.IsZero() || result.ObservedAt.Before(before.ObservedAt) || after.ObservedAt.Before(result.ObservedAt) || now.Before(after.ObservedAt) || !now.Before(before.ValidUntil) || !now.Before(after.ValidUntil) {
		return fail()
	}
	result.AuthorizationSHA256 = before.AuthorizationSHA256
	result.EffectiveTLSExpiresAt = expires
	return result, nil
}

func readDatabaseHealth(ctx context.Context, id hostmongo.Identity, ca []byte, password host.Secret,
	primary func(context.Context, hostmongo.Identity, []byte, host.Secret) (hostmongo.PrimarySnapshot, error),
	pbm func(context.Context, hostmongo.Identity, []byte, host.Secret) (hostmongo.Snapshot, error),
) (DatabaseHealthObservation, error) {
	if ctx == nil || ctx.Err() != nil || primary == nil || pbm == nil {
		return DatabaseHealthObservation{}, errDatabaseHealth
	}
	first, primaryErr := primary(ctx, id, ca, password)
	if ctx.Err() != nil {
		return DatabaseHealthObservation{}, errDatabaseHealth
	}
	second, pbmErr := pbm(ctx, id, ca, password)
	now := time.Now().UTC()
	if ctx.Err() != nil {
		return DatabaseHealthObservation{}, errDatabaseHealth
	}
	primaryOK := primaryErr == nil && first.ReplicaSet == id.ReplicaSet && first.Node == id.MemberDNS+":27017" && databaseHealthFresh(first.ObservedAt, now)
	pbmOK := pbmErr == nil && second.ReplicaSet == id.ReplicaSet && second.Node == id.MemberDNS+":27017" && databaseHealthFresh(second.ObservedAt, now)
	return DatabaseHealthObservation{Schema: "HostDatabaseHealthV1", PrimaryAvailable: primaryOK, PBMAgentAvailable: pbmOK, PBMStorageReachable: pbmOK && second.StorageHealthy, ObservedAt: now}, nil
}

func databaseHealthFresh(at, now time.Time) bool {
	return !at.IsZero() && at.Location() == time.UTC && !now.Before(at) && now.Sub(at) <= 30*time.Second
}
