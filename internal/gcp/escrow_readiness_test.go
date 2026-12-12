// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// These composition fixtures manufacture private evidence deliberately. Provider
// response validation is tested in the component suites; this is not live proof.
type escrowReadinessFixture struct {
	inherited EscrowInheritanceObservation
	audit     EscrowAuditObservation
	sinks     EscrowSinkObservation
	iam       EscrowResourceIAMObservation
	access    escrowWriteAccessObservation
	identity  HostBackupIdentity
	disks     HostDiskBinding
	calls     []string
	fail      string
	hook      func(string)
}

func (f *escrowReadinessFixture) step(ctx context.Context, name string) error {
	f.calls = append(f.calls, name)
	if f.hook != nil {
		f.hook(name)
	}
	if name == f.fail {
		return errors.New("synthetic provider failure")
	}
	return ctx.Err()
}
func (f *escrowReadinessFixture) ObserveEscrowInheritance(ctx context.Context, _ string, _ config.ProvisioningConfiguration) (EscrowInheritanceObservation, error) {
	return f.inherited, f.step(ctx, "inheritance")
}
func (f *escrowReadinessFixture) ObserveEscrowAudit(ctx context.Context, _ string, _ config.ProvisioningConfiguration) (EscrowAuditObservation, error) {
	return f.audit, f.step(ctx, "audit")
}
func (f *escrowReadinessFixture) ObserveEscrowSinks(ctx context.Context, _ string, _ config.ProvisioningConfiguration, _ []EscrowSinkIdentity) (EscrowSinkObservation, error) {
	return f.sinks, f.step(ctx, "sinks")
}
func (f *escrowReadinessFixture) ObserveEscrowResourceIAM(ctx context.Context, _ string, _ config.ProvisioningConfiguration, _ EscrowSinkObservation) (EscrowResourceIAMObservation, error) {
	return f.iam, f.step(ctx, "iam")
}
func (f *escrowReadinessFixture) observeEscrowWriteAccess(ctx context.Context, _ string, _ config.ProvisioningConfiguration, _ []EscrowSinkIdentity, _ EscrowSinkObservation, _ EscrowResourceIAMObservation) (escrowWriteAccessObservation, error) {
	return f.access, f.step(ctx, "write-access")
}
func (f *escrowReadinessFixture) ObserveHostBackupIdentity(ctx context.Context, _ HostDiskTarget, _ IAMServiceAccountObservation) (HostBackupIdentity, error) {
	return f.identity, f.step(ctx, "identity")
}
func (f *escrowReadinessFixture) ObserveHostDisks(ctx context.Context, _ HostDiskTarget) (HostDiskBinding, error) {
	return f.disks, f.step(ctx, "disks")
}

func newEscrowReadinessFixture(t *testing.T) (EscrowReadinessRequest, *escrowReadinessFixture, time.Time) {
	t.Helper()
	metadata, desired := escrowMetadataFixture(t)
	c := metadata.Configuration
	target, _, _, _ := hostDiskFixture(t)
	target.Instance.Name, target.Data.Name = c.Instance(), c.DataDisk()
	now := fixedClock()
	writer := IAMServiceAccountObservation{Email: desired.WriterServiceAccount(), Name: "projects/" + c.Project() + "/serviceAccounts/" + desired.WriterServiceAccount(), ProjectID: c.Project(), UniqueID: "123456789012345678901", Etag: "c3ludGhldGlj"}
	request := hostoperation.Request{Project: target.Project, Zone: target.Zone, InstanceID: target.Instance.ID, BootDevice: target.Boot.Device, DataDevice: target.Data.Device, ManifestSHA256: c.Revision(), Scripts: []string{"mdb-root-init"}, ExpiresAt: now.Add(time.Minute)}
	r := EscrowReadinessRequest{Configuration: c, Writer: writer, Host: target, Request: request}
	for _, secret := range desired.Secrets() {
		r.Sinks = append(r.Sinks, EscrowSinkIdentity{secret.Key, secret.Name, now.Add(-time.Minute)})
	}
	data := []byte(`{"compositionFixture":true}`)
	digest := backupHash(data)
	account, sha, until := target.Account, desired.SHA256(), now.Add(50*time.Second)
	reader := &escrowReadinessFixture{
		inherited: EscrowInheritanceObservation{data: data, digest: digest, account: account, configurationSHA256: sha, observedAt: now, validUntil: until, noReaderGrants: true},
		audit:     EscrowAuditObservation{data, digest, account, sha, now, until},
		sinks:     EscrowSinkObservation{data, digest, account, sha, now, until},
		iam:       EscrowResourceIAMObservation{data, digest, account, sha, now, until},
		access:    escrowWriteAccessObservation{data, digest, account, sha, now, until},
		identity:  HostBackupIdentity{target: target, writer: writer, observedAt: now, validUntil: until, digest: strings.Repeat("a", 64)},
		disks:     HostDiskBinding{target: target, observedAt: now, validUntil: until},
	}
	return r, reader, now
}
func TestEscrowReadinessBindsRequestAndCapsLifetime(t *testing.T) {
	r, reader, now := newEscrowReadinessFixture(t)
	original := r.Request
	original.Scripts = append([]string(nil), original.Scripts...)
	reader.hook = func(stage string) {
		if stage == "inheritance" {
			r.Request.Scripts[0] = "changed"
		}
	}
	got, err := observeEscrowReadiness(context.Background(), reader, func() time.Time { return now }, 5*time.Second, r.Host.Account, r)
	if err != nil {
		t.Fatal(err)
	}
	desired, err := host.RenderProvisionedEscrow(r.Configuration)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(reader.calls, []string{"inheritance", "audit", "sinks", "iam", "write-access", "identity", "disks"}) || got.ValidUntil() != now.Add(5*time.Second) || !got.MatchesHostRequest(r.Host.Account, original, desired, now) || got.MatchesHostRequest(r.Host.Account, r.Request, desired, now) {
		t.Fatal("binding, order or outer deadline lost")
	}
	raw := got.JSON()
	raw[0] ^= 1
	if backupHash(got.JSON()) != got.SHA256() {
		t.Fatal("caller changed evidence")
	}
	if got.MatchesHostRequest(r.Host.Account, original, desired, got.ValidUntil()) || got.MatchesHostRequest("foreign@example.invalid", original, desired, now) {
		t.Fatal("expired or foreign evidence admitted")
	}
}
func TestEscrowReadinessStopsAtFailureOrLostFreshness(t *testing.T) {
	for _, stage := range []string{"inheritance", "audit", "sinks", "iam", "write-access", "identity", "disks"} {
		for _, fault := range []string{"provider", "cancel", "expiry", "regression"} {
			t.Run(stage+"/"+fault, func(t *testing.T) {
				r, reader, now := newEscrowReadinessFixture(t)
				at := now
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				reader.hook = func(current string) {
					if current != stage {
						return
					}
					switch fault {
					case "provider":
						reader.fail = stage
					case "cancel":
						cancel()
					case "expiry":
						at = r.Request.ExpiresAt
					case "regression":
						at = now.Add(-time.Second)
					}
				}
				got, err := observeEscrowReadiness(ctx, reader, func() time.Time { return at }, time.Minute, r.Host.Account, r)
				if err == nil || got.SHA256() != "" || reader.calls[len(reader.calls)-1] != stage {
					t.Fatal("partial evidence or later read after failure")
				}
			})
		}
	}
}
func TestEscrowReadinessRejectsInheritedReadersAndStaleEarlierEvidence(t *testing.T) {
	for _, fault := range []string{"reader", "expired earlier", "replaced host", "replaced writer", "corrupt IAM"} {
		t.Run(fault, func(t *testing.T) {
			r, reader, now := newEscrowReadinessFixture(t)
			at := now
			switch fault {
			case "reader":
				reader.inherited.noReaderGrants = false
			case "expired earlier":
				reader.inherited.validUntil = now.Add(time.Second)
				reader.hook = func(stage string) {
					if stage == "disks" {
						at = now.Add(2 * time.Second)
					}
				}
			case "replaced host":
				reader.disks.target.Instance.ID = "2999"
			case "replaced writer":
				reader.identity.writer.UniqueID = "223456789012345678901"
			case "corrupt IAM":
				reader.iam.data = []byte(`{}`)
			}
			got, err := observeEscrowReadiness(context.Background(), reader, func() time.Time { return at }, time.Minute, r.Host.Account, r)
			if err == nil || len(got.JSON()) != 0 {
				t.Fatal("unsafe escrow evidence admitted")
			}
		})
	}
}

func TestEscrowReadinessRequiresExactTrustedReaderCoverage(t *testing.T) {
	for _, fault := range []string{"exact", "extra"} {
		t.Run(fault, func(t *testing.T) {
			r, reader, now := newEscrowReadinessFixture(t)
			configuration, desired := trustedEscrowFixture(t)
			r.Configuration = configuration
			r.Request.ManifestSHA256 = configuration.Revision()
			for _, field := range []*string{&reader.inherited.configurationSHA256, &reader.audit.configurationSHA256, &reader.sinks.configurationSHA256, &reader.iam.configurationSHA256, &reader.access.configurationSHA256} {
				*field = desired.SHA256()
			}
			reader.inherited.noReaderGrants = false
			for _, trusted := range desired.TrustedProjectReaders() {
				reader.inherited.readerGrants = append(reader.inherited.readerGrants, escrowInheritedGrant{"project", trusted.Role, trusted.Member, false})
			}
			if fault == "extra" {
				reader.inherited.readerGrants = append(reader.inherited.readerGrants, escrowInheritedGrant{"project", "roles/secretmanager.secretAccessor", "group:other@example.invalid", false})
			}
			got, err := observeEscrowReadiness(context.Background(), reader, func() time.Time { return now }, time.Minute, r.Host.Account, r)
			if fault == "exact" && (err != nil || !got.MatchesHostRequest(r.Host.Account, r.Request, desired, now)) {
				t.Fatal("exact trusted-reader composition rejected", err)
			}
			if fault == "extra" && (err == nil || len(got.JSON()) != 0 || len(reader.calls) != 1) {
				t.Fatal("extra reader reached later escrow steps")
			}
		})
	}
}
func TestEscrowReadinessRejectsScopeBeforeProvider(t *testing.T) {
	for _, fault := range []string{"account", "manifest", "instance", "sink", "duplicate sink", "future sink", "writer", "expired"} {
		t.Run(fault, func(t *testing.T) {
			r, reader, now := newEscrowReadinessFixture(t)
			account := r.Host.Account
			switch fault {
			case "account":
				account = "foreign@example.invalid"
			case "manifest":
				r.Request.ManifestSHA256 = strings.Repeat("f", 64)
			case "instance":
				r.Host.Instance.Name = "foreign"
			case "sink":
				r.Sinks[0].Name = "projects/foreign-project/secrets/foreign"
			case "duplicate sink":
				r.Sinks[1] = r.Sinks[0]
			case "future sink":
				r.Sinks[0].CreatedAt = now.Add(time.Second)
			case "writer":
				r.Writer.Disabled = true
			case "expired":
				r.Request.ExpiresAt = now
			}
			got, err := observeEscrowReadiness(context.Background(), reader, func() time.Time { return now }, time.Minute, account, r)
			if err == nil || got.SHA256() != "" || len(reader.calls) != 0 {
				t.Fatal("invalid scope reached provider")
			}
		})
	}
}
