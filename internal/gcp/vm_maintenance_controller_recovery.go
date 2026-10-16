// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"strings"
	"time"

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
func (s *maintenanceControllerSession) verifyRecoveryForStop(c *ReadClient, running, retained []byte, maxBytes int64, until time.Time) error {
	if s == nil || c == nil || c.clock == nil || c.boundary == nil || maxBytes <= 0 || maxBytes > 1<<40 {
		return s.refuseReceiptCommand()
	}
	s.mu.Lock()
	if !s.current() || s.bridged == nil || s.pitrBytes != nil || s.bridged.Bridge.Size <= 0 || s.bridged.Bridge.Size >= maxBytes {
		s.failed = true
		s.mu.Unlock()
		return s.refuseReceiptCommand()
	}
	h, input := s.history, *s.bridged
	s.mu.Unlock()
	verifier, err := c.NewPITRByteVerifier(h.review.Account, h.basis.protection.Home, h.basis.recovery.bucket, input.Bridge.Size)
	if err != nil {
		return s.refuseReceiptCommand()
	}
	pitr, err := verifier.VerifyPITRBytes(s.ctx, input)
	if err != nil {
		return s.refuseReceiptCommand()
	}
	if err = s.recordPITRBytes(pitr, until); err != nil {
		return err
	}
	route, err := c.VerifyClaimedOriginalVMMaintenanceRouteBytes(s.ctx, OriginalVMMaintenanceClaimedRouteOptions{
		Directory: h.basis.source.directory, ReviewJSON: s.approval.PlanJSON(), Account: h.review.Account, Project: h.review.Project, Input: input, ByteReceipt: pitr,
	}, maxBytes-input.Bridge.Size)
	if err != nil {
		return s.refuseReceiptCommand()
	}
	if err = s.recordRouteBytes(route, until); err != nil {
		return err
	}
	boundary, err := c.InspectOriginalVMMaintenanceProviderBoundary(s.ctx, OriginalVMMaintenanceProviderBoundaryOptions{
		Directory: h.basis.source.directory, Approval: s.approval, RunningForecastJSON: running, RetainedForecastJSON: retained,
	})
	if err != nil {
		return s.refuseReceiptCommand()
	}
	return s.recordProviderBoundary(boundary, until)
}
