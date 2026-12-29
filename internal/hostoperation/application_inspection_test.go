// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

func applicationHistoryFixture(t *testing.T) (*os.Root, *SignedBootAuthorization, map[string]enrollmentFileRecord, string, time.Time) {
	t.Helper()
	_, supported, _, _ := protectionInputFixture(t)
	root, pin, at, key := enrolledBootFixture(t, func(input *RunnerInput) {
		input.Manifest = supported.Manifest
		input.Request.ManifestSHA256 = supported.Request.ManifestSHA256
	})
	proof, records, err := loadEnrolledBoot(root, pin, at.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var enrolled SessionEnrollmentReceipt
	if json.Unmarshal(records["controller-enrollment.result.json"].data, &enrolled) != nil {
		t.Fatal("enrollment")
	}
	input, err := ParseRunnerInput(records["operation-input.json"].data, enrolled.RecordedAt)
	if err != nil {
		t.Fatal(err)
	}
	desired, err := host.RenderProvisionedAccess(input.configuration)
	if err != nil {
		t.Fatal(err)
	}
	permit := AccessProtectionPermit{Schema: "HostAccessProtectionV1", ClaimSHA256: proof.grant.ClaimSHA256, ManifestSHA256: desired.ManifestRevision(), ConfigurationSHA256: desired.SHA256(), ProtectionSHA256: strings.Repeat("e", 64), ProjectNumber: proof.Configuration().Resources.ProjectNumber, ObservedAt: at, ValidUntil: at.Add(time.Minute)}
	raw, _ := json.Marshal(permit)
	signed, err := VerifyAccessPermit(key.Public().(ed25519.PublicKey), raw, ed25519.Sign(key, raw), at)
	if err != nil {
		t.Fatal(err)
	}
	receipt := testAccessReceipt(permit, desired, proof.grant.OperationID, at)
	receipt.CA.SHA256 = proof.Configuration().Files[5].SHA256
	raw, _ = json.Marshal(receipt)
	if err := writeEnrollmentFile(root, "host.access.protection.json", signed.evidence); err != nil {
		t.Fatal(err)
	}
	if err := writeEnrollmentFile(root, "host.access.result.json", raw); err != nil {
		t.Fatal(err)
	}
	return root, proof, records, maintenanceDigest(raw), at.Add(time.Hour)
}

func TestApplicationAccessHistoryPinsOriginalReceiptAndFiles(t *testing.T) {
	for _, fault := range []string{"none", "hash", "signature", "foreign-key", "schema", "owner", "ca", "missing-standby", "failed-journal", "replacement", "changed-after", "enrollment-after"} {
		t.Run(fault, func(t *testing.T) {
			root, proof, enrollment, digest, now := applicationHistoryFixture(t)
			if fault == "hash" {
				digest = strings.Repeat("0", 64)
			}

			switch fault {
			case "signature", "foreign-key":
				raw, readErr := readEnrollmentFile(root, "host.access.protection.json", 32<<10)
				if readErr != nil {
					t.Fatal(readErr)
				}
				var e struct {
					Schema    string `json:"schema"`
					PublicKey []byte `json:"publicKey"`
					Document  []byte `json:"document"`
					Signature []byte `json:"signature"`
				}
				if json.Unmarshal(raw, &e) != nil {
					t.Fatal("evidence")
				}
				if fault == "signature" {
					e.Signature[0] ^= 1
				} else {
					e.PublicKey[0] ^= 1
				}
				raw, _ = json.Marshal(e)
				if err := os.WriteFile(root.Name()+"/host.access.protection.json", raw, 0600); err != nil {
					t.Fatal(err)
				}

			case "schema", "owner", "ca", "missing-standby":
				raw, err := readEnrollmentFile(root, "host.access.result.json", 32<<10)
				if err != nil {
					t.Fatal(err)
				}
				var r AccessReceipt
				if json.Unmarshal(raw, &r) != nil {
					t.Fatal("receipt")
				}
				switch fault {
				case "schema":
					r.Schema = "HostAccessWriteV2"
				case "owner":
					r.Profiles[0].Identity.OperationID = "op-ffffffffffffffff"
				case "ca":
					r.CA.SHA256 = strings.Repeat("f", 64)
				case "missing-standby":
					r.Profiles[0].Standby = hostmongo.ApplicationUserState{}
				}
				raw, _ = json.Marshal(r)
				digest = maintenanceDigest(raw)
				if err := os.WriteFile(root.Name()+"/host.access.result.json", raw, 0600); err != nil {
					t.Fatal(err)
				}
			case "failed-journal":
				if err := writeEnrollmentFile(root, "host.access.failed.json", []byte(`{}`)); err != nil {
					t.Fatal(err)
				}
			}
			h, err := loadApplicationAccessHistory(root, proof, enrollment, digest, now)
			want := fault == "none" || fault == "replacement" || fault == "changed-after" || fault == "enrollment-after"
			if (err == nil) != want {
				t.Fatal("history acceptance", fault, err)
			}
			if !want {
				if h.digest != "" || h.receipt.Complete || len(h.records) != 0 {
					t.Fatal("partial history escaped")
				}
				return
			}
			if h.digest != digest || !h.receipt.Complete || h.revalidate(root) != nil {
				t.Fatal("original evidence lost")
			}
			if fault == "replacement" {
				raw := h.records["host.access.result.json"].data
				if err := writeEnrollmentFile(root, "replacement.json", raw); err != nil {
					t.Fatal(err)
				}
				if err := root.Rename("replacement.json", "host.access.result.json"); err != nil {
					t.Fatal(err)
				}
				if h.revalidate(root) == nil {
					t.Fatal("same bytes in replacement file accepted")
				}
			}
			if fault == "changed-after" {
				if err := os.WriteFile(root.Name()+"/host.access.result.json", []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
				if h.revalidate(root) == nil {
					t.Fatal("changed source accepted")
				}
			}
			if fault == "enrollment-after" {
				if err := os.WriteFile(root.Name()+"/operation-input.json", []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
				if _, err := loadApplicationAccessHistory(root, proof, enrollment, digest, now); err == nil {
					t.Fatal("changed enrollment accepted")
				}
			}
		})
	}
}

func TestApplicationPairInspectionRejectsDriftAndUnknownConnections(t *testing.T) {
	for _, fault := range []string{"none", "both-active", "uuid", "owner", "state", "drift", "user-error", "connection-error", "connection-user", "connection-node", "negative", "overflow", "late", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			root, proof, records, digest, historicalNow := applicationHistoryFixture(t)
			h, err := loadApplicationAccessHistory(root, proof, records, digest, historicalNow)
			if err != nil {
				t.Fatal(err)
			}
			id := hostmongo.Identity{ReplicaSet: "example", MemberDNS: "db.example.internal"}
			at := time.Now().UTC().Add(-time.Second)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			reads, counts := 0, 0
			users := func(ctx context.Context, id hostmongo.Identity, ca []byte, password host.Secret, u hostmongo.ApplicationUser) (hostmongo.ApplicationUserState, error) {
				reads++
				at = at.Add(time.Millisecond)
				row := h.receipt.Profiles[0].Identity
				if u.Name == h.receipt.Profiles[0].Standby.User {
					row = h.receipt.Profiles[0].Standby
				}
				row.ObservedAt = at
				if fault == "both-active" {
					row.State = "active"
				}
				switch fault {
				case "uuid":
					row.UserID = strings.Repeat("f", 32)
				case "owner":
					row.OperationID = "op-ffffffffffffffff"
				case "state":
					row.State = "unknown"
				case "drift":
					if reads >= 3 {
						row.DocumentSHA256 = strings.Repeat("f", 64)
					}
				case "user-error":
					return hostmongo.ApplicationUserState{}, errors.New("unavailable")
				}
				return row, nil
			}
			connections := func(ctx context.Context, id hostmongo.Identity, ca []byte, password host.Secret, user string) (hostmongo.ApplicationConnections, error) {
				counts++
				at = at.Add(time.Millisecond)
				row := hostmongo.ApplicationConnections{ReplicaSet: id.ReplicaSet, Node: id.MemberDNS, User: user, AuthDB: "admin", Active: 1, Idle: 2, StartedAt: at, ObservedAt: at}
				switch fault {
				case "connection-error":
					return hostmongo.ApplicationConnections{}, errors.New("unavailable")
				case "connection-user":
					row.User = "foreign-a"
				case "connection-node":
					row.Node = "foreign.internal"
				case "negative":
					row.Active = -1
				case "overflow":
					row.Active = int(^uint(0) >> 1)
					row.Idle = row.Active
				case "canceled":
					cancel()
				}
				return row, nil
			}
			clock := func() time.Time {
				if fault == "late" {
					return at.Add(61 * time.Second)
				}
				return at
			}
			pairs, earliest, err := readApplicationPairs(ctx, h, id, nil, host.Secret{}, users, connections, clock)
			good := fault == "none" || fault == "both-active"
			if (err == nil) != good {
				t.Fatal("inspection acceptance", fault, err)
			}
			if !good {
				if pairs != nil || !earliest.IsZero() {
					t.Fatal("partial observation escaped")
				}
				return
			}
			if len(pairs) != 1 || reads != 4 || counts != 2 || earliest.IsZero() || pairs[0].A.UserID != h.receipt.Profiles[0].Identity.UserID || pairs[0].B.UserID != h.receipt.Profiles[0].Standby.UserID || pairs[0].ConnectionsA.Idle != 2 {
				t.Fatal("identity or complete connection sample lost")
			}
		})
	}
}
