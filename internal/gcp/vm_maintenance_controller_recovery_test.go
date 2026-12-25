// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

func maintenanceRecoveryPITRFixture(s *maintenanceControllerSession) hostoperation.PITRByteVerification {
	input := *s.bridged
	target := s.history.basis.recovery.storageTarget(s.history.basis.source)
	now := s.clock().UTC()
	hash := strings.Repeat("b", 64)
	return hostoperation.PITRByteVerification{Schema: "PITRByteVerificationV1", InputSHA256: input.SHA256(), Bucket: target.Bucket,
		BucketDescriptorSHA256: hash, BucketSettingsSHA256: hash, Object: target.Prefix + input.Bridge.File, Generation: "123", Metageneration: "1",
		Size: input.Bridge.Size, DecodedSize: input.Bridge.Size, CRC32C: "AAAAAA==", SHA256: hash, ObservedAt: now, VerifiedAt: now, ValidUntil: now.Add(90 * time.Second)}
}

func TestMaintenanceRecoveryCommandsBindEvidenceBeforeServiceStop(t *testing.T) {
	base := newMaintenanceSessionFixture(t)
	_ = base.manager.Stop(context.Background())
	cases := []struct {
		fault    string
		commands int32
	}{
		{"none", 7}, {"foreign PITR bucket", 4}, {"expired PITR", 4}, {"foreign route history", 5}, {"route before acknowledgement", 5},
		{"foreign provider approval", 6}, {"wrong pitr-bytes acknowledgement", 5}, {"wrong route-bytes acknowledgement", 6}, {"wrong provider-boundary acknowledgement", 7},
		{"canceled", 4}, {"missing provider client", 4},
	}
	for i, tt := range cases {
		t.Run(tt.fault, func(t *testing.T) {
			f := base.forOperation(t, fmt.Sprintf("op-%016x", i+500))
			var received atomic.Int32
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			reads := maintenanceControllerReads{
				admission: func(context.Context) ([]byte, error) {
					return json.Marshal(struct {
						Schema, ApprovalSHA256, ReviewSHA256, ServiceEvidenceSHA256 string
						ValidUntil                                                  time.Time
					}{"OriginalVMMaintenanceAdmissionV1", f.approval.Scope().EnvelopeSHA256, f.h.digest, f.h.review.ServiceEvidenceSHA256, f.clock().Add(time.Minute)})
				},
				during: func(ctx context.Context, public ed25519.PublicKey, signed []byte, work func(context.Context, *hosttransport.MaintenanceSession) error) error {
					return duringOriginalVMMaintenanceSession(ctx, f.h, f.access, public, signed, f.clock, f.reads(func(context.Context) (net.Conn, error) { return maintenanceSessionSSH(t, f, tt.fault, &received), nil }), work)
				},
			}
			verified := false
			var leaked *maintenanceControllerSession
			_, err := duringOwnedOriginalVMMaintenanceSession(ctx, f.h, f.approval, f.owner, f.key, issuedMaintenanceHostCredential(f.access), f.clock, reads, func(s *maintenanceControllerSession) error {
				leaked = s
				if err := s.begin(s.requestUntil); err != nil {
					return err
				}
				if _, err := s.pausePITR(s.requestUntil); err != nil {
					return err
				}
				if _, err := s.drainPITR(s.requestUntil); err != nil {
					return err
				}
				if _, err := s.bridgePITR(s.requestUntil); err != nil {
					return err
				}
				pitr := maintenanceRecoveryPITRFixture(s)
				switch tt.fault {
				case "foreign PITR bucket":
					pitr.Bucket = "foreign-example-bucket"
				case "expired PITR":
					pitr.ValidUntil = f.clock().Add(-time.Second)
				case "canceled":
					cancel()
				case "missing provider client":
					return s.verifyRecoveryForStop(nil, nil, nil, nil, 0)
				}
				if err := s.recordPITRBytes(pitr, s.requestUntil); err != nil {
					return err
				}
				if s.pitrBytes == nil {
					return errors.New("PITR acknowledgement not retained")
				}
				raw, _ := json.Marshal(pitr)
				now := f.clock()
				hash := strings.Repeat("c", 64)
				route := vmmaintenance.RouteBytes{Schema: "OriginalVMMaintenanceRouteBytesV1", HistorySHA256: s.history.digest,
					InputSHA256: s.bridged.SHA256(), ByteReceiptSHA256: backupHash(raw), HomeRouteSHA256: hash, SelectedPairsSHA256: hash, VerifiedPairsSHA256: hash,
					Objects: s.bridged.Window.Chunks + 3, DownloadedBytes: 1000, ObservedAt: now, CompletedAt: now, ValidUntil: pitr.ValidUntil}
				switch tt.fault {
				case "foreign route history":
					route.HistorySHA256 = hash
				case "route before acknowledgement":
					route.ObservedAt = s.pitrRecordedAt.Add(-time.Nanosecond)
				}
				if err := s.recordRouteBytes(route, s.requestUntil); err != nil {
					return err
				}
				if s.routeBytes == nil {
					return errors.New("route acknowledgement not retained")
				}
				now = f.clock()
				provider := vmmaintenance.ProviderBoundary{Schema: "OriginalVMMaintenanceProviderBoundaryV1", HistorySHA256: s.history.digest,
					ApprovalSHA256: s.approval.Scope().EnvelopeSHA256, RecoverySHA256: s.history.review.RecoverySHA256, RecoveryRouteSHA256: hash, RecoveryProtectionSHA256: hash,
					ComputeSHA256: hash, CostComparisonSHA256: hash, ObservedAt: now, CompletedAt: now, ValidUntil: now.Add(30 * time.Second)}
				if tt.fault == "foreign provider approval" {
					provider.ApprovalSHA256 = hash
				}
				if err := s.recordProviderBoundary(provider, s.requestUntil); err != nil {
					return err
				}
				if s.providerBoundary == nil || s.providerJournalSHA256 != strings.Repeat("a", 64) {
					return errors.New("provider acknowledgement not retained")
				}
				verified = true
				// Deliberately stop before any service signal. This test proves only the
				// recovery stages; an unfinished session must never report completion.
				return errors.New("recovery verification checkpoint; no service stop")
			})
			if err == nil || received.Load() != tt.commands || verified != (tt.fault == "none") {
				t.Fatal("unexpected recovery command outcome", tt.fault, err, received.Load(), verified)
			}
			if leaked == nil || !leaked.failed {
				t.Fatal("unfinished or rejected session retained authority")
			}
			before := received.Load()
			if leaked.recordPITRBytes(hostoperation.PITRByteVerification{}, f.clock()) == nil || received.Load() != before {
				t.Fatal("failed recovery stage retried")
			}
		})
	}
}

func TestMaintenanceJournalAcknowledgementRejectsMalformedEvidence(t *testing.T) {
	good := `{"sha256":"` + strings.Repeat("a", 64) + `"}`
	for _, raw := range []string{`{}`, `{"sha256":""}`, `{"sha256":"` + strings.Repeat("0", 64) + `"}`, good + `{}`, ` ` + good, strings.Replace(good, `"sha256":`, `"other":`, 1), strings.Replace(good, `}`, `,"extra":true}`, 1)} {
		if _, ok := maintenanceJournalAcknowledgement([]byte(raw)); ok {
			t.Fatal("malformed acknowledgement accepted")
		}
	}
	if _, ok := maintenanceJournalAcknowledgement([]byte(good)); !ok {
		t.Fatal("valid acknowledgement rejected")
	}
	var missing *maintenanceControllerSession
	if missing.recordPITRBytes(hostoperation.PITRByteVerification{}, time.Now().UTC()) == nil || missing.recordRouteBytes(vmmaintenance.RouteBytes{}, time.Now().UTC()) == nil || missing.recordProviderBoundary(vmmaintenance.ProviderBoundary{}, time.Now().UTC()) == nil || missing.verifyRecoveryForStop(nil, nil, nil, nil, 0) == nil {
		t.Fatal("missing session accepted")
	}
}
