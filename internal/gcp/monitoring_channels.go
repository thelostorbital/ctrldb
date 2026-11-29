// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"time"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

//go:embed monitoring_channels.py
var sdkMonitoringChannelsProgram string

type monitoringChannelsTarget struct {
	Account       string `json:"account"`
	Project       string `json:"project"`
	ProjectNumber string `json:"projectNumber"`
}

func (t monitoringChannelsTarget) valid() bool {
	return accountPattern.MatchString(t.Account) && runProjectPattern.MatchString(t.Project) && iamUniqueIDPattern.MatchString(t.ProjectNumber)
}

// Inventory is observation only, never channel custody or delivery proof.
type monitoringChannelInventory struct {
	target                 monitoringChannelsTarget
	observedAt, validUntil time.Time
	channels               []monitoringChannel
}

func parseMonitoringChannels(raw []byte, t monitoringChannelsTarget) ([]monitoringChannel, error) {
	var w struct {
		monitoringChannelsTarget
		Schema   string            `json:"schema"`
		Channels []json.RawMessage `json:"channels"`
	}
	if !t.valid() || len(raw) > 2<<20 || decodeProviderJSON(raw, &w, false) != nil || w.Schema != "MonitoringChannelsV1" || w.monitoringChannelsTarget != t || w.Channels == nil || len(w.Channels) > 4000 {
		return nil, errInvalidJSON
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != 5 || fields["account"] == nil || fields["project"] == nil || fields["projectNumber"] == nil || fields["schema"] == nil || fields["channels"] == nil {
		return nil, errInvalidJSON
	}
	out := make([]monitoringChannel, 0, len(w.Channels))
	seen := map[string]bool{}
	for _, rawChannel := range w.Channels {
		channel, err := parseMonitoringChannel(rawChannel, t.Project, t.ProjectNumber)
		if err != nil || seen[channel.id] {
			return nil, errInvalidJSON
		}
		seen[channel.id] = true
		out = append(out, channel)
	}
	return out, nil
}

func (c *ReadClient) observeMonitoringChannels(ctx context.Context, target monitoringChannelsTarget) (monitoringChannelInventory, error) {
	fail := func() (monitoringChannelInventory, error) { return monitoringChannelInventory{}, errInvalidJSON }
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || !target.valid() {
		return fail()
	}
	started := c.clock().UTC()
	if started.IsZero() {
		return fail()
	}
	until := started.Add(c.evidenceTTL)
	ctx, cancel := context.WithTimeout(ctx, c.evidenceTTL)
	defer cancel()
	common, _, err := c.readIdentity(ctx, commandContext{account: target.Account, project: target.Project})
	if err != nil || common.projectNumber != target.ProjectNumber {
		return fail()
	}
	read := func() ([]byte, error) { return c.googleIdentity.monitoringChannels(ctx, target) }
	if c.googleIdentity == nil {
		request := runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: c.commandTimeout, StdoutLimitBytes: 2 << 20, StderrLimitBytes: readStderrLimit}
		runtime, err := c.sdkRuntime(ctx)
		if err != nil {
			return fail()
		}
		read = func() ([]byte, error) {
			result, err := c.boundary.runSDKMonitoringChannels(ctx, request, runtime, target)
			if err != nil || result.Stderr.String() != "" {
				return nil, errInvalidJSON
			}
			return result.Stdout, nil
		}
	}
	previous := started
	var first []byte
	var channels []monitoringChannel
	for i := 0; i < 2; i++ {
		at := c.clock().UTC()
		if ctx.Err() != nil || at.Before(previous) || !at.Before(until) {
			return fail()
		}
		previous = at
		stdout, err := read()
		if err != nil {
			return fail()
		}
		channels, err = parseMonitoringChannels(stdout, target)
		if err != nil {
			return fail()
		}
		if i == 0 {
			first = bytes.Clone(stdout)
		} else if !bytes.Equal(first, stdout) {
			return fail()
		}
	}
	final, _, err := c.readIdentity(ctx, common)
	ended := c.clock().UTC()
	if err != nil || final != common || ctx.Err() != nil || ended.Before(previous) || !ended.Before(until) {
		return fail()
	}
	return monitoringChannelInventory{target, started, until, channels}, nil
}
