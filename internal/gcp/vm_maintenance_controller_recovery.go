// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
)

// The hash acknowledges a host journal write, not an independent provider read.
// Provider evidence is obtained below before the signed command is dispatched.
func maintenanceJournalAcknowledgement(raw []byte) (string, bool) {
	var receipt struct {
		SHA256 string `json:"sha256"`
	}
	if !canonicalGrowthRecord(raw, &receipt) || !storageSHA256Pattern.MatchString(receipt.SHA256) || receipt.SHA256 == strings.Repeat("0", 64) {
		return "", false
	}
	return receipt.SHA256, true
}

func (s *maintenanceControllerSession) recordPITRBytes(proof hostoperation.PITRByteVerification, until time.Time) error {
	if s == nil {
		return s.refuseReceiptCommand()
	}
	s.mu.Lock()
	if !s.current() || s.bridged == nil || s.pitrBytes != nil {
		s.failed = true
		s.mu.Unlock()
		return s.refuseReceiptCommand()
	}
	input, request := *s.bridged, s.request.SHA256()
	target := s.history.basis.recovery.storageTarget(s.history.basis.source)
	valid := func(now time.Time) bool {
		return proof.Matches(input, now) && proof.ObservedAt.Compare(input.Bridge.ObservedAt) >= 0 && proof.Bucket == target.Bucket && proof.Object == target.Prefix+input.Bridge.File
	}
	if !valid(s.last) {
		s.failed = true
		s.mu.Unlock()
		return s.refuseReceiptCommand()
	}
	s.mu.Unlock()
	raw, err := json.Marshal(proof)
	if err != nil {
		return s.refuseReceiptCommand()
	}
	_, err = s.exchange("pitr-bytes", raw, until, func(ctx context.Context, result hostoperation.MaintenanceCommandResult) error {
		_, ok := maintenanceJournalAcknowledgement(result.Receipt)
		if ctx.Err() != nil || !ok || s.request.SHA256() != request || !valid(result.CompletedAt) || !valid(s.clock().UTC()) {
			return errVMMaintenanceSession
		}
		copy := proof
		s.pitrBytes = &copy
		s.pitrRecordedAt = result.CompletedAt
		return nil
	})
	return err
}

func (s *maintenanceControllerSession) recordRouteBytes(proof vmmaintenance.RouteBytes, until time.Time) error {
	if s == nil {
		return s.refuseReceiptCommand()
	}
	s.mu.Lock()
	if !s.current() || s.bridged == nil || s.pitrBytes == nil || s.routeBytes != nil {
		s.failed = true
		s.mu.Unlock()
		return s.refuseReceiptCommand()
	}
	input, pitr, request := *s.bridged, *s.pitrBytes, s.request.SHA256()
	pitrRaw, err := json.Marshal(pitr)
	valid := func(now time.Time) bool {
		return err == nil && pitr.Matches(input, now) && proof.Matches(s.history.digest, input.SHA256(), backupHash(pitrRaw), now) &&
			!proof.ObservedAt.Before(s.pitrRecordedAt) && !proof.ValidUntil.After(pitr.ValidUntil) && !proof.ValidUntil.After(s.history.review.ValidUntil) &&
			input.Window.Chunks > 0 && proof.Objects-3 >= input.Window.Chunks
	}
	if !valid(s.last) {
		s.failed = true
		s.mu.Unlock()
		return s.refuseReceiptCommand()
	}
	s.mu.Unlock()
	raw, err := json.Marshal(proof)
	if err != nil {
		return s.refuseReceiptCommand()
	}
	_, err = s.exchange("route-bytes", raw, until, func(ctx context.Context, result hostoperation.MaintenanceCommandResult) error {
		_, ok := maintenanceJournalAcknowledgement(result.Receipt)
		if ctx.Err() != nil || !ok || s.request.SHA256() != request || !valid(result.CompletedAt) || !valid(s.clock().UTC()) {
			return errVMMaintenanceSession
		}
		copy := proof
		s.routeBytes = &copy
		s.routeRecordedAt = result.CompletedAt
		return nil
	})
	return err
}

func (s *maintenanceControllerSession) recordProviderBoundary(proof vmmaintenance.ProviderBoundary, until time.Time) error {
	if s == nil {
		return s.refuseReceiptCommand()
	}
	s.mu.Lock()
	if !s.current() || s.routeBytes == nil || s.providerBoundary != nil {
		s.failed = true
		s.mu.Unlock()
		return s.refuseReceiptCommand()
	}
	route, request := *s.routeBytes, s.request.SHA256()
	valid := func(now time.Time) bool {
		return route.ValidAt(now) && proof.Matches(s.history.digest, s.approval.Scope().EnvelopeSHA256, s.history.review.RecoverySHA256, now) &&
			!proof.ObservedAt.Before(s.routeRecordedAt)
	}
	if !valid(s.last) {
		s.failed = true
		s.mu.Unlock()
		return s.refuseReceiptCommand()
	}
	s.mu.Unlock()
	raw, err := json.Marshal(proof)
	if err != nil {
		return s.refuseReceiptCommand()
	}
	_, err = s.exchange("provider-boundary", raw, until, func(ctx context.Context, result hostoperation.MaintenanceCommandResult) error {
		digest, ok := maintenanceJournalAcknowledgement(result.Receipt)
		if ctx.Err() != nil || !ok || s.request.SHA256() != request || !valid(result.CompletedAt) || !valid(s.clock().UTC()) {
			return errVMMaintenanceSession
		}
		copy := proof
		s.providerBoundary = &copy
		s.providerJournalSHA256 = digest
		return nil
	})
	return err
}

// verifyRecoveryForStop connects concrete SDK reads to this retained, owned
// host session. Its input is the authenticated bridge already acknowledged by
// that host. The total byte cap covers the bridge read plus both home/DR copies.
// It grants no VM mutation and leaves the host fence intact on every failure.
// The signed host request lives two minutes; these provider reads take
// several at live provider speed, so it is renewed in the background while
// each read runs and before each exchange (live restart a97e789b).
func (s *maintenanceControllerSession) verifyRecoveryForStop(c *ReadClient, owner *control.DeploymentOwnership, running, retained []byte, maxBytes int64) error {
	if s == nil || c == nil || c.clock == nil || c.boundary == nil || owner == nil || maxBytes <= 0 || maxBytes > 1<<40 {
		return s.refuseReceiptCommand()
	}
	renewed := func(stage string) (time.Time, error) {
		if err := s.refreshRestartIfNeeded(owner); err != nil {
			return time.Time{}, s.refuseAt(stage + " > request renewal")
		}
		until := s.restartDeadline()
		if until.IsZero() {
			return time.Time{}, s.refuseAt(stage + " > deadline")
		}
		return until, nil
	}
	s.mu.Lock()
	if !s.current() || s.bridged == nil || s.pitrBytes != nil || s.bridged.Bridge.Size <= 0 || maxBytes <= 1 {
		s.failed = true
		s.mu.Unlock()
		return s.refuseReceiptCommand()
	}
	h, input := s.history, *s.bridged
	s.mu.Unlock()
	// The DR catch-up already ran before the bridge (prepareOriginalRestart).
	// The stored chunk leaves at least one byte of the read budget for the route;
	// the route then receives what the verified stored object did not use.
	verifier, err := c.NewPITRByteVerifier(h.review.Account, h.basis.protection.Home, h.basis.recovery.bucket, maxBytes-1)
	if err != nil {
		return s.refuseAt("PITR byte verifier")
	}
	var pitr hostoperation.PITRByteVerification
	if err := s.whileRenewing(owner, func() (err error) { pitr, err = verifier.VerifyPITRBytes(s.ctx, input); return err }); err != nil {
		return s.refuseAt("PITR bytes")
	}
	until, err := renewed("PITR bytes exchange")
	if err != nil {
		return err
	}
	if err = s.recordPITRBytes(pitr, until); err != nil {
		return s.refuseAt("PITR bytes exchange")
	}
	var route vmmaintenance.RouteBytes
	var routeErr error
	if err := s.whileRenewing(owner, func() error {
		route, routeErr = c.verifyOriginalVMMaintenanceRouteBytes(s.ctx, h, input, pitr, maxBytes-pitr.Size)
		return routeErr
	}); err != nil {
		return s.refuseAt("route bytes", routeErr)
	}
	if until, err = renewed("route bytes exchange"); err != nil {
		return err
	}
	if err = s.recordRouteBytes(route, until); err != nil {
		return s.refuseAt("route bytes exchange")
	}
	var boundary vmmaintenance.ProviderBoundary
	var boundaryErr error
	if err := s.whileRenewing(owner, func() error {
		boundary, boundaryErr = c.inspectOriginalVMMaintenanceProviderBoundaryBefore(s.ctx, h, s.approval, running, retained, false, func() error {
			return s.refreshRestartWithin(owner, restartBeforeVMReadAllowance)
		})
		return boundaryErr
	}); err != nil {
		return s.refuseAt("provider check before host stop", boundaryErr)
	}
	// The provider check bounds every exchange from here to the engine stop;
	// renew only when the held request cannot cover the stop chain.
	if err := s.refreshRestartBeforeStop(owner); err != nil {
		return s.refuseAt("provider check exchange > request renewal")
	}
	if until = s.restartDeadline(); until.IsZero() {
		return s.refuseAt("provider check exchange > deadline")
	}
	if err = s.recordProviderBoundary(boundary, until); err != nil {
		return s.refuseAt("provider check exchange")
	}
	return nil
}

// whileRenewing runs read while a background loop renews the signed host
// request before it expires (it is renewed only with under 45 s left). The
// read uses no host exchange; renewals are host exchanges serialized by the
// session mutex. A failed renewal consumes the session; read's error wins.
func (s *maintenanceControllerSession) whileRenewing(owner *control.DeploymentOwnership, read func() error) error {
	return whileRenewingRequest(func() error { return s.refreshRestartIfNeeded(owner) }, read)
}

// whileRenewingRequest runs read while a background loop calls refresh every
// ten seconds; refresh renews the signed host request only when it nears
// expiry. Used by the preparation and the post-restart resume sessions.
func whileRenewingRequest(refresh func() error, read func() error) error {
	stop := make(chan struct{})
	renewal := make(chan error, 1)
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				renewal <- nil
				return
			case <-ticker.C:
				if err := refresh(); err != nil {
					renewal <- err
					return
				}
			}
		}
	}()
	err := read()
	close(stop)
	if renewErr := <-renewal; err == nil && renewErr != nil {
		return renewErr
	}
	return err
}
