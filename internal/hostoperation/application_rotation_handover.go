// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// ApplicationRotationHandoverObservation contains measured connection evidence.
// The first sample is historical; only the final sample has a live read window.
// Neither this report nor its Converged flag grants retirement authority.
type ApplicationRotationHandoverObservation struct {
	Schema                string                                     `json:"schema"`
	Acknowledgement       ApplicationRotationRestartAcknowledgement  `json:"acknowledgement"`
	AcknowledgementSHA256 string                                     `json:"acknowledgementSHA256"`
	First                 ApplicationRotationPublicationObservation  `json:"first"`
	Second                *ApplicationRotationPublicationObservation `json:"second"`
	Converged             bool                                       `json:"converged"`
	ObservedAt            time.Time                                  `json:"observedAt"`
	ValidUntil            time.Time                                  `json:"validUntil"`
}

// ObserveHandover consumes a fresh admitted restart acknowledgement. If the
// first sample is eligible, it waits at least 30 seconds before a second native
// read, revalidating ownership during the wait. Nonconvergence is a read result;
// a subsequent attempt needs fresh acknowledgement and starts both samples anew.
func (s *ApplicationRotationCustody) ObserveHandover(ctx context.Context) (ApplicationRotationHandoverObservation, error) {
	if s == nil {
		return ApplicationRotationHandoverObservation{}, ErrApplicationRotationRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() (ApplicationRotationHandoverObservation, error) {
		s.failed = true
		s.clearRecoveryEvidence()
		return ApplicationRotationHandoverObservation{}, ErrApplicationRotationRequest
	}
	if s.restart == nil || s.revalidate(ctx, s.request) != nil {
		return fail()
	}
	ack := *s.restart
	history, err := loadRotationPublishedHistory(s.root, s.pin, s.request, walltime.Now())
	if err != nil || !ack.matches(s.request, history, walltime.Now()) {
		return fail()
	}
	started := walltime.Now()
	until := started.Add(time.Duration(s.request.request.Review.Lifecycle.WaitForRestartSeconds) * time.Second)
	if s.request.request.ValidUntil.Before(until) {
		until = s.request.request.ValidUntil
	}
	bounded, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	result, err := collectRotationHandover(bounded, s.request, ack, s.observePublication, func(ctx context.Context, at time.Time) error { return s.waitForHandover(ctx, at) }, walltime.Now)
	if err != nil || history.check(s.root) != nil || s.revalidate(bounded, s.request) != nil || history.check(s.root) != nil || bounded.Err() != nil || !walltime.Now().Before(result.ValidUntil) {
		return fail()
	}
	// The result remains evidence only. Later retirement must independently
	// recheck users, recovery, both versions and continuous native custody.
	if result.Converged && s.retainHandover(result, history, ack, started, walltime.Now()) != nil {
		return fail()
	}
	if bounded.Err() != nil || !walltime.Now().Before(result.ValidUntil) {
		return fail()
	}
	return result, nil
}

// Caller holds mu. Cancellation of the session interrupts the wait immediately;
// provider renewal reads cannot revive an expired previous ownership proof.
func (s *ApplicationRotationCustody) waitForHandover(ctx context.Context, until time.Time) error {
	for {
		remaining := time.Until(until)
		if remaining <= 0 {
			return s.revalidate(ctx, s.request)
		}
		if remaining > 10*time.Second {
			remaining = 10 * time.Second
		}
		timer := time.NewTimer(remaining)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ErrApplicationRotationRequest
		case <-timer.C:
		}
		if s.revalidate(ctx, s.request) != nil {
			return ErrApplicationRotationRequest
		}
	}
}

// The callbacks are package-private test seams. Production always uses native
// publication reads and ownership revalidation; no public report can be supplied.
func collectRotationHandover(ctx context.Context, request ParsedApplicationRotationRequest, ack applicationRotationRestart, observe func(context.Context) (ApplicationRotationPublicationObservation, error), wait func(context.Context, time.Time) error, clock func() time.Time) (ApplicationRotationHandoverObservation, error) {
	fail := func() (ApplicationRotationHandoverObservation, error) {
		return ApplicationRotationHandoverObservation{}, ErrApplicationRotationRequest
	}
	if ctx == nil || ctx.Err() != nil || observe == nil || wait == nil || clock == nil || request.request.Review.Lifecycle == nil {
		return fail()
	}
	started := clock().UTC()
	if !handoverAcknowledgementBound(ack, request, started) {
		return fail()
	}
	first, err := observe(ctx)
	now := clock().UTC()
	if err != nil || ctx.Err() != nil || !handoverSampleBound(first, request, ack, started, now) {
		return fail()
	}
	result := ApplicationRotationHandoverObservation{Schema: "HostApplicationRotationHandoverObservationV1", Acknowledgement: ack.value, AcknowledgementSHA256: ack.digest, First: first, ObservedAt: now, ValidUntil: first.Users.ValidUntil}
	if !handoverConnectionsEligible(first, request.request.Review) {
		return result, nil
	}
	secondStart := first.Users.ObservedAt.Add(30 * time.Second)
	if wait(ctx, secondStart) != nil || ctx.Err() != nil || clock().UTC().Before(secondStart) {
		return fail()
	}
	second, err := observe(ctx)
	now = clock().UTC()
	if err != nil || ctx.Err() != nil || !handoverSampleBound(second, request, ack, secondStart, now) || first.PreviousVersion != second.PreviousVersion || first.PublicationSHA256 != second.PublicationSHA256 {
		return fail()
	}
	result.Second, result.ObservedAt, result.ValidUntil = &second, now, second.Users.ValidUntil
	result.Converged = handoverConnectionsEligible(second, request.request.Review)
	return result, nil
}

func handoverSampleBound(o ApplicationRotationPublicationObservation, request ParsedApplicationRotationRequest, ack applicationRotationRestart, started, now time.Time) bool {
	raw, err := json.Marshal(ack.value)
	if err != nil || ack.digest != maintenanceDigest(raw) || !request.fresh(now) || ack.value.RequestSHA256 != request.SHA256() || o.Schema != "HostApplicationRotationPublicationObservationV1" || o.RequestSHA256 != request.SHA256() || o.PublicationSHA256 != ack.value.PublicationSHA256 || o.PublishedVersion != ack.value.PublishedVersion || o.Users.ObservedAt.Before(started) || o.Users.ObservedAt.After(now) || !now.Before(o.Users.ValidUntil) || o.Users.ValidUntil.After(request.request.ValidUntil) {
		return false
	}
	count := 0
	for _, pair := range o.Users.Pairs {
		if pair.Profile != request.request.Review.Profile {
			continue
		}
		count++
		if pair.A.User != request.request.Review.ActiveUser || pair.B.User != request.request.Review.StandbyUser || pair.ConnectionsA.User != pair.A.User || pair.ConnectionsB.User != pair.B.User || pair.ConnectionsA.StartedAt.Before(started) || pair.ConnectionsA.StartedAt.Before(ack.value.IssuedAt) || pair.ConnectionsB.StartedAt.Before(pair.ConnectionsA.ObservedAt) || pair.ConnectionsA.ObservedAt.Before(pair.ConnectionsA.StartedAt) || pair.ConnectionsB.ObservedAt.Before(pair.ConnectionsB.StartedAt) || pair.ConnectionsB.ObservedAt.After(o.Users.ObservedAt) {
			return false
		}
	}
	return count == 1
}

func handoverAcknowledgementBound(ack applicationRotationRestart, request ParsedApplicationRotationRequest, at time.Time) bool {
	v := ack.value
	raw, err := json.Marshal(v)
	if err != nil || ack.digest != maintenanceDigest(raw) || !request.fresh(at) || request.request.Review.Schema != "ApplicationRotationReviewV2" || request.request.Review.Lifecycle == nil || request.request.Review.Lifecycle.RestartMode != "manual" || v.Schema != "HostApplicationRotationRestartAcknowledgementV1" || v.RequestSHA256 != request.SHA256() {
		return false
	}
	for _, stamp := range []time.Time{v.RestartedAt, v.IssuedAt, v.ValidUntil, at} {
		if stamp.IsZero() || stamp.Location() != time.UTC {
			return false
		}
	}
	return !v.RestartedAt.Before(v.PublishedVersion.AddedAt) && !v.IssuedAt.Before(v.RestartedAt) && !v.IssuedAt.Before(request.request.IssuedAt) && !at.Before(v.IssuedAt) && at.Before(v.ValidUntil) && !v.ValidUntil.After(v.IssuedAt.Add(30*time.Second)) && !v.ValidUntil.After(request.request.ValidUntil) && v.IssuedAt.Sub(v.RestartedAt) <= time.Duration(request.request.Review.Lifecycle.WaitForRestartSeconds)*time.Second
}

func handoverConnectionsEligible(o ApplicationRotationPublicationObservation, review ApplicationRotationReview) bool {
	if review.Lifecycle == nil {
		return false
	}
	for _, pair := range o.Users.Pairs {
		if pair.Profile != review.Profile {
			continue
		}
		old, next := pair.ConnectionsA, pair.ConnectionsB
		return old.Active == 0 && old.Idle == 0 && next.Active >= 0 && next.Idle >= 0 && next.Active <= 10000 && next.Idle <= 10000 && next.Active+next.Idle <= 10000 && (next.Active+next.Idle > 0 || review.Lifecycle.AllowIdle)
	}
	return false
}

// MatchesOriginal verifies a received report's semantics. The caller must also
// authenticate its transport and match the acknowledgement to the signed input.
// Historical validation of First never renews its expired observation window.
func (o ApplicationRotationHandoverObservation) MatchesOriginal(request ParsedApplicationRotationRequest, proof *SignedBootAuthorization, desired host.AccessConfiguration, original AccessReceipt, started, completed, now time.Time) bool {
	if !request.fresh(now) || completed.IsZero() || completed.Location() != time.UTC || now.Location() != time.UTC || o.Schema != "HostApplicationRotationHandoverObservationV1" || o.ObservedAt.Location() != time.UTC || o.ValidUntil.Location() != time.UTC || o.ObservedAt.Before(started) || o.ObservedAt.After(completed) || completed.After(now) || !now.Before(o.ValidUntil) {
		return false
	}
	ack := applicationRotationRestart{o.Acknowledgement, o.AcknowledgementSHA256}
	firstAt := o.First.Users.ObservedAt
	if !handoverAcknowledgementBound(ack, request, started) || firstAt.After(o.ObservedAt) || !o.First.MatchesOriginal(request, proof, desired, original, started, firstAt, firstAt) || !handoverSampleBound(o.First, request, ack, started, firstAt) {
		return false
	}
	eligible := handoverConnectionsEligible(o.First, request.request.Review)
	if o.Second == nil {
		return !eligible && !o.Converged && o.ValidUntil.Equal(o.First.Users.ValidUntil)
	}
	secondStart := firstAt.Add(30 * time.Second)
	if !eligible || !o.Second.MatchesOriginal(request, proof, desired, original, secondStart, completed, now) || !handoverSampleBound(*o.Second, request, ack, secondStart, now) || o.First.PreviousVersion != o.Second.PreviousVersion || !o.ValidUntil.Equal(o.Second.Users.ValidUntil) || o.Second.Users.ObservedAt.After(o.ObservedAt) {
		return false
	}
	return o.Converged == handoverConnectionsEligible(*o.Second, request.request.Review)
}
