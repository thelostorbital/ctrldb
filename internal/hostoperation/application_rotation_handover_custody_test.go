// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

// The publication chain is a synthetic already-validated private value here.
// Its signature parser has separate coverage; these tests exercise only the
// retention boundary, byte/inode custody and evidence phase transitions.
func retainedHandoverFixture(t *testing.T) (*ApplicationRotationCustody, *rotationPublishedHistory, applicationRotationRestart, ApplicationRotationHandoverObservation, time.Time, time.Time) {
	t.Helper()
	proof, original, request, ack, start, sample := rotationHandoverFixture(t, false)
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	history := &rotationPublishedHistory{}
	for i, name := range rotationPreparationNames {
		raw, err := json.Marshal(struct {
			Index int `json:"index"`
		}{i})
		if err != nil {
			t.Fatal(err)
		}
		if err := root.WriteFile(name, raw, 0600); err != nil {
			t.Fatal(err)
		}
		info, err := root.Lstat(name)
		if err != nil {
			t.Fatal(err)
		}
		history.files[i] = &enrollmentFileRecord{data: raw, identity: info}
	}
	profile := original.desired.Profiles()[0]
	history.preparation.AuthorizationSHA256 = proof.SHA256()
	history.preparation.Request = request.request
	history.preparation.Desired.Active.Name = profile.User
	history.preparation.Desired.Standby.Name = profile.StandbyUser
	history.preparation.Desired.ActiveBefore.UserID = original.receipt.Profiles[0].Identity.UserID
	history.prepared.Prepared.Standby.UserID = original.receipt.Profiles[0].Standby.UserID
	history.publication.Parent = profile.Secret
	history.publication.PreviousVersion = original.receipt.Profiles[0].Secret
	history.result.Version = ack.value.PublishedVersion
	ack.value.PublicationSHA256 = maintenanceDigest(history.files[5].data)
	raw, _ := json.Marshal(ack.value)
	ack.digest = maintenanceDigest(raw)
	first := sample(start)
	second := sample(first.Users.ObservedAt.Add(30 * time.Second))
	first.PublicationSHA256, second.PublicationSHA256 = ack.value.PublicationSHA256, ack.value.PublicationSHA256
	report := ApplicationRotationHandoverObservation{"HostApplicationRotationHandoverObservationV1", ack.value, ack.digest, first, &second, true, second.Users.ObservedAt, second.Users.ValidUntil}
	s := &ApplicationRotationCustody{root: root, request: request, native: &bootHostCustody{proof: proof}, history: original}
	return s, history, ack, report, start, second.Users.ObservedAt
}

func TestApplicationRotationHandoverRetentionRejectsUnprovenInput(t *testing.T) {
	for _, fault := range []string{"none", "not-converged", "missing-second", "changed-ack", "changed-publication", "changed-original", "changed-proof", "expired-at-admission", "missing-native", "changed-file"} {
		t.Run(fault, func(t *testing.T) {
			s, history, ack, report, start, accepted := retainedHandoverFixture(t)
			switch fault {
			case "not-converged":
				report.Converged = false
			case "missing-second":
				report.Second = nil
			case "changed-ack":
				ack.value.RestartedAt = ack.value.RestartedAt.Add(time.Nanosecond)
			case "changed-publication":
				history.result.Version.Version += "0"
			case "changed-original":
				history.publication.PreviousVersion.Version += "0"
			case "changed-proof":
				history.preparation.AuthorizationSHA256 = strings.Repeat("f", 64)
			case "expired-at-admission":
				accepted = report.ValidUntil
			case "missing-native":
				s.native = nil
			case "changed-file":
				if s.root.WriteFile(rotationPreparationNames[5], []byte(`{}`), 0600) != nil {
					t.Fatal("change")
				}
			}
			err := s.retainHandover(report, history, ack, start, accepted)
			if (err == nil) != (fault == "none") {
				t.Fatal("retention boundary", err)
			}
			if fault != "none" && s.handover != nil {
				t.Fatal("failed retention exposed evidence")
			}
		})
	}
}

func TestApplicationRotationHandoverRetentionIsHistoricalAndDetached(t *testing.T) {
	s, history, ack, report, start, accepted := retainedHandoverFixture(t)
	if s.retainHandover(report, history, ack, start, accepted) != nil {
		t.Fatal("retention")
	}
	data := bytes.Clone(s.handover.data)
	report.First.Users.Pairs[0].A.UserID = "changed"
	report.Second.Users.Pairs[0].B.UserID = "changed"
	if !bytes.Equal(data, s.handover.data) || s.handover.check(s.root, s.request, accepted) != nil {
		t.Fatal("public report aliased retained history")
	}
	late := report.ValidUntil.Add(time.Nanosecond)
	if !late.Before(s.request.request.ValidUntil) || s.handover.check(s.root, s.request, late) != nil {
		t.Fatal("historical evidence incorrectly renewed or discarded")
	}
	if s.handover.check(s.root, s.request, s.request.request.ValidUntil) == nil {
		t.Fatal("expired request revived")
	}
	request := s.request
	request.digest = strings.Repeat("f", 64)
	if s.handover.check(s.root, request, accepted) == nil {
		t.Fatal("changed request accepted")
	}
	copy := *s.handover
	copy.data = bytes.Clone(copy.data)
	copy.data[0] = 'x'
	if copy.check(s.root, s.request, accepted) == nil {
		t.Fatal("tampered bytes accepted")
	}
	// Same bytes in a replacement inode do not preserve publication custody.
	name := rotationPreparationNames[5]
	if s.root.Rename(name, "saved.json") != nil || s.root.WriteFile(name, history.files[5].data, 0600) != nil {
		t.Fatal("replace")
	}
	if s.handover.check(s.root, s.request, accepted) == nil {
		t.Fatal("inode replacement accepted")
	}
}

func TestApplicationRotationRecoveryConsumesRestartButPreservesHistoricalHandover(t *testing.T) {
	s, history, ack, report, start, accepted := retainedHandoverFixture(t)
	if s.retainHandover(report, history, ack, start, accepted) != nil {
		t.Fatal("retention")
	}
	retained := s.handover
	s.restart = &ack
	s.evidence = &applicationRotationEvidence{digest: "old"}
	s.retirementEvidence = &applicationRotationRetirementEvidence{digest: "old"}
	s.graceDelegation = &applicationGraceDelegation{}
	s.recovery = &ApplicationRotationRecoveryObservation{Schema: "old"}
	next := ApplicationRotationRecoveryObservation{Schema: "HostApplicationRotationRecoveryV1", RequestSHA256: s.request.SHA256(), ObservedAt: accepted}
	s.retainRecovery(next, host.PBMStorageConfiguration{})
	if s.restart != nil || s.evidence != nil || s.retirementEvidence != nil || s.graceDelegation != nil || s.recovery == nil || *s.recovery != next || s.handover != retained || s.handover.check(s.root, s.request, accepted) != nil {
		t.Fatal("recovery phase retained stale testimony or lost historical handover")
	}
	next.Schema = "caller-change"
	if s.recovery.Schema != "HostApplicationRotationRecoveryV1" {
		t.Fatal("recovery result aliases caller")
	}
	s.retirementEvidence = &applicationRotationRetirementEvidence{digest: "old"}
	s.graceDelegation = &applicationGraceDelegation{}
	s.clearRecoveryEvidence()
	if s.handover != nil || s.recovery != nil || s.retirementEvidence != nil || s.graceDelegation != nil {
		t.Fatal("phase reset retained evidence")
	}
}
