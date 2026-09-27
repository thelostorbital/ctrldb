// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

var errDatabaseHealth = errors.New("enrolled database health prerequisites unverified")

// DatabaseHealthObservation reports two independent reads, not backup/PITR
// recoverability or service activation. False includes unavailable/unknown;
// provider diagnostics and credentials are deliberately omitted.
type DatabaseHealthObservation struct {
	Schema                string    `json:"schema"`
	AuthorizationSHA256   string    `json:"authorizationSHA256"`
	PrimaryAvailable      bool      `json:"primaryAvailable"`
	PBMAgentAvailable     bool      `json:"pbmAgentAvailable"`
	PBMStorageReachable   bool      `json:"pbmStorageReachable"`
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
	result, err := readDatabaseHealth(ctx, id, ca, password, hostmongo.ObservePrimary, hostmongo.ObservePBM)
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
	fresh := func(at time.Time) bool {
		return !at.IsZero() && at.Location() == time.UTC && !now.Before(at) && now.Sub(at) <= 30*time.Second
	}
	primaryOK := primaryErr == nil && first.ReplicaSet == id.ReplicaSet && first.Node == id.MemberDNS+":27017" && fresh(first.ObservedAt)
	pbmOK := pbmErr == nil && second.ReplicaSet == id.ReplicaSet && second.Node == id.MemberDNS+":27017" && fresh(second.ObservedAt)
	return DatabaseHealthObservation{Schema: "HostDatabaseHealthV1", PrimaryAvailable: primaryOK, PBMAgentAvailable: pbmOK, PBMStorageReachable: pbmOK && second.StorageHealthy, ObservedAt: now}, nil
}
