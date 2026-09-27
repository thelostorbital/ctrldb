// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"time"
)

// NotificationChannelSummary deliberately omits destinations, arbitrary labels,
// descriptions and provider user metadata. Unknown enabled state stays unknown.
type NotificationChannelSummary struct {
	Name               string `json:"name"`
	Type               string `json:"type"`
	Enabled            *bool  `json:"enabled,omitempty"`
	VerificationStatus string `json:"verificationStatus,omitempty"`
}

// NotificationChannelsReport is display data, not custody, delivery proof or
// authority to modify a channel. It cannot be imported into an execution gate.
type NotificationChannelsReport struct {
	Schema             string                       `json:"schema"`
	Account            string                       `json:"account"`
	Project            string                       `json:"project"`
	ProjectNumber      string                       `json:"projectNumber"`
	ObservedAt         time.Time                    `json:"observedAt"`
	ValidUntil         time.Time                    `json:"validUntil"`
	Channels           []NotificationChannelSummary `json:"channels"`
	DeliveryVerified   bool                         `json:"deliveryVerified"`
	MutationAuthorized bool                         `json:"mutationAuthorized"`
}

func notificationChannelsReport(v monitoringChannelInventory) NotificationChannelsReport {
	report := NotificationChannelsReport{Schema: "NotificationChannelsV1", Account: v.target.Account,
		Project: v.target.Project, ProjectNumber: v.target.ProjectNumber,
		ObservedAt: v.observedAt, ValidUntil: v.validUntil,
		Channels: make([]NotificationChannelSummary, 0, len(v.channels))}
	for _, channel := range v.channels {
		summary := NotificationChannelSummary{Name: channel.name, Type: channel.kind, VerificationStatus: channel.verification}
		if channel.enabledKnown {
			enabled := channel.enabled
			summary.Enabled = &enabled
		}
		report.Channels = append(report.Channels, summary)
	}
	return report
}

// ReadNotificationChannels discovers the numeric project identity rather than
// accepting it from display JSON. The underlying reader brackets two complete
// inventories with identity checks. The outer deadline includes this discovery.
func (c *ReadClient) ReadNotificationChannels(ctx context.Context, account, project string) (NotificationChannelsReport, error) {
	fail := func() (NotificationChannelsReport, error) { return NotificationChannelsReport{}, ErrReadRejected }
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !accountPattern.MatchString(account) || !runProjectPattern.MatchString(project) {
		return fail()
	}
	started := c.clock().UTC()
	if started.IsZero() {
		return fail()
	}
	until := started.Add(c.evidenceTTL)
	ctx, cancel := context.WithTimeout(ctx, c.evidenceTTL)
	defer cancel()
	common, _, err := c.readIdentity(ctx, commandContext{account: account, project: project})
	now := c.clock().UTC()
	if err != nil || ctx.Err() != nil || now.Before(started) || !now.Before(until) {
		return fail()
	}
	inventory, err := c.observeMonitoringChannels(ctx, monitoringChannelsTarget{account, project, common.projectNumber})
	ended := c.clock().UTC()
	if err != nil || ctx.Err() != nil || inventory.observedAt.Before(now) || ended.Before(inventory.observedAt) || !ended.Before(until) || !ended.Before(inventory.validUntil) {
		return fail()
	}
	inventory.observedAt = started
	if until.Before(inventory.validUntil) {
		inventory.validUntil = until
	}
	return notificationChannelsReport(inventory), nil
}
