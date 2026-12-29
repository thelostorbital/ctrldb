// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"net/http"
	"os"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
)

func TestApplicationRotationPublicationRequiresRetainedNativeAuthority(t *testing.T) {
	for _, fault := range []string{"preparation-consent", "missing-native", "already-attempted", "missing-proof", "missing-prepared", "missing-recovery", "missing-evidence", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			secret, err := host.NewDatabasePassword()
			if err != nil {
				t.Fatal(err)
			}
			p := &rotationPreparationState{credential: secret, intent: &hostmongo.ApplicationRotationPrepareIntent{}, prepared: &hostmongo.ApplicationRotationPrepared{}}
			// A complete local journal cannot manufacture live authority.
			for i := 0; i < 4; i++ {
				if p.write(root, i, map[string]int{"stage": i}) != nil {
					t.Fatal("fixture journal")
				}
			}
			s := &ApplicationRotationCustody{ctx: ctx, root: root, preparation: p, recovery: &ApplicationRotationRecoveryObservation{}, evidence: &applicationRotationEvidence{}}
			s.request.request.Review.Schema = "ApplicationRotationReviewV2"
			calls := 0
			transport := rotationPublishRefusingTransport{calls: &calls}
			s.api, s.metadata = &http.Client{Transport: transport}, &http.Client{Transport: transport}
			switch fault {
			case "preparation-consent":
				s.request.request.Review.Schema = "ApplicationRotationReviewV1"
			case "already-attempted":
				p.publicationAttempted = true
			case "missing-proof":
				p.files[3] = nil
			case "missing-prepared":
				p.prepared = nil
			case "missing-recovery":
				s.recovery = nil
			case "missing-evidence":
				s.evidence = nil
			case "canceled":
				cancel()
			}
			result, err := s.publishPrepared(ctx)
			if err == nil || result.Schema != "" || calls != 0 || !s.failed || len(p.credential.CopyBytes()) != 0 || s.evidence != nil || s.recovery != nil {
				t.Fatal("refused publication dispatched work or retained credential")
			}
			for _, name := range rotationPreparationNames[4:] {
				if _, err := root.Lstat(name); !os.IsNotExist(err) {
					t.Fatal("refusal created publication journal")
				}
			}
		})
	}
}

type rotationPublishRefusingTransport struct{ calls *int }

func (r rotationPublishRefusingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	*r.calls++
	return nil, ErrApplicationRotationRequest
}

func TestApplicationRotationPublicationSelectsOnlyReviewedOriginalProfile(t *testing.T) {
	_, _, _, history, review := rotationReviewFixture(t)
	for _, fault := range []string{"none", "profile", "secret", "active", "standby", "prepared-active", "prepared-standby", "reversed-history"} {
		t.Run(fault, func(t *testing.T) {
			s := &ApplicationRotationCustody{history: history, preparation: &rotationPreparationState{desired: hostmongo.ApplicationRotationPreparation{Active: hostmongo.ApplicationUser{Name: review.ActiveUser}, Standby: hostmongo.ApplicationUser{Name: review.StandbyUser}}}}
			s.request.request.Review = review
			switch fault {
			case "profile":
				s.request.request.Review.Profile = "foreign"
			case "secret":
				s.request.request.Review.Secret += "-foreign"
			case "active":
				s.request.request.Review.ActiveUser = "foreign-a"
			case "standby":
				s.request.request.Review.StandbyUser = "foreign-b"
			case "prepared-active":
				s.preparation.desired.Active.Name = "foreign-a"
			case "prepared-standby":
				s.preparation.desired.Standby.Name = "foreign-b"
			case "reversed-history":
				s.request.request.Review.ActiveUser, s.request.request.Review.StandbyUser = review.StandbyUser, review.ActiveUser
				s.preparation.desired.Active.Name, s.preparation.desired.Standby.Name = review.StandbyUser, review.ActiveUser
			}
			profile, ok := s.rotationPublicationProfile()
			if ok != (fault == "none") || ok && (profile.User != review.StandbyUser || profile.Secret != review.Secret) {
				t.Fatal("publication profile binding")
			}
		})
	}
}

func TestApplicationRotationPublicationRecordsCannotBeReplayedOrReplaced(t *testing.T) {
	for _, index := range []int{4, 5} {
		t.Run(rotationPreparationNames[index], func(t *testing.T) {
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			p := &rotationPreparationState{}
			for i := 0; i <= index; i++ {
				if p.write(root, i, map[string]int{"stage": i}) != nil {
					t.Fatal("ordered record")
				}
			}
			if p.write(root, index, map[string]int{"stage": index}) == nil || (*rotationPreparationState)(nil).check(root) == nil {
				t.Fatal("publication record was replayable")
			}
			name := rotationPreparationNames[index]
			if root.Rename(name, "saved.json") != nil || root.WriteFile(name, p.files[index].data, 0600) != nil {
				t.Fatal("replacement fixture")
			}
			if p.check(root) == nil {
				t.Fatal("same-content replacement accepted")
			}
		})
	}
}
