// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"regexp"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// ComputeIdentity must come from the reviewed plan and authoritative creation
// or adoption evidence. A matching name alone is never an incarnation binding.
type ComputeIdentity struct {
	Name      string
	ID        string
	CreatedAt time.Time
}
type HostDiskIdentity struct {
	ComputeIdentity
	Device string
}
type HostDiskTarget struct {
	Account, Project, Zone string
	Instance               ComputeIdentity
	Boot, Data             HostDiskIdentity
}

// HostDiskBinding is a read observation, not ownership, approval, quiescence or
// mutation authority. It binds two zonal persistent disks to one running guest.
// A controller must freshly observe it before host dispatch while retaining its
// environment lock. Guest metadata and mounted-volume checks remain required.
type HostDiskBinding struct {
	target                 HostDiskTarget
	observedAt, validUntil time.Time
}

func (b HostDiskBinding) MatchesHost(request hostoperation.Request, now time.Time) bool {
	return !b.observedAt.IsZero() && !now.Before(b.observedAt) && now.Before(b.validUntil) && now.Before(request.ExpiresAt) && request.Project == b.target.Project && request.Zone == b.target.Zone && request.InstanceID == b.target.Instance.ID && request.BootDevice == b.target.Boot.Device && request.DataDevice == b.target.Data.Device
}
func (b HostDiskBinding) Target() HostDiskTarget { return b.target }
func (b HostDiskBinding) ObservedAt() time.Time  { return b.observedAt }
func (b HostDiskBinding) ValidUntil() time.Time  { return b.validUntil }

var hostDiskZonePattern = regexp.MustCompile(`^[a-z]+(?:-[a-z0-9]+)+[0-9]-[a-z]$`)

// Host identity and attachment observations have a shorter lifetime than
// general provider evidence. Protection scheduling must use this same cap.
const hostBindingMaxLifetime = time.Minute

func validHostDiskTarget(t HostDiskTarget, now time.Time) bool {
	if !accountPattern.MatchString(t.Account) || !iamProjectIDPattern.MatchString(t.Project) || !hostDiskZonePattern.MatchString(t.Zone) || now.IsZero() {
		return false
	}
	for _, id := range []ComputeIdentity{t.Instance, t.Boot.ComputeIdentity, t.Data.ComputeIdentity} {
		if !networkNamePattern.MatchString(id.Name) || !validNetworkID(id.ID) || id.CreatedAt.IsZero() || id.CreatedAt.After(now) {
			return false
		}
	}
	return t.Boot.ID != t.Data.ID && t.Boot.Name != t.Data.Name && t.Boot.Device != t.Data.Device && networkNamePattern.MatchString(t.Boot.Device) && networkNamePattern.MatchString(t.Data.Device)
}

// ObserveHostDisks reads by numeric incarnation, never falling back to a name.
// It repeats the whole instance/disk observation to reject changes between reads.
// This cannot make independent provider reads atomic or fence an external actor.
func (c *ReadClient) ObserveHostDisks(ctx context.Context, target HostDiskTarget) (HostDiskBinding, error) {
	binding, _, err := c.observeHostDisks(ctx, target, false)
	return binding, err
}

func (c *ReadClient) observeHostDisks(ctx context.Context, target HostDiskTarget, capacity bool) (HostDiskBinding, hostDiskSnapshot, error) {
	fail := func(kind ReadFailureKind) (HostDiskBinding, hostDiskSnapshot, error) {
		return HostDiskBinding{}, hostDiskSnapshot{}, &ReadError{kind: kind, source: "host disk attachment binding"}
	}
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil {
		return fail(ReadFailureInvalid)
	}
	started := c.clock().UTC()
	if !validHostDiskTarget(target, started) {
		return fail(ReadFailureInvalid)
	}
	until := started.Add(c.evidenceTTL)
	if short := started.Add(hostBindingMaxLifetime); short.Before(until) {
		until = short
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(started))
	defer cancel()
	// Use the existing explicit credential/configuration and SDK-version gate.
	command, _, err := c.readIdentity(ctx, commandContext{account: target.Account, project: target.Project, zone: target.Zone})
	if err != nil {
		return HostDiskBinding{}, hostDiskSnapshot{}, err
	}
	projection := hostDiskProjection
	if capacity {
		projection += ",sizeGb,type"
	}
	var prior []byte
	var snapshot hostDiskSnapshot
	for pass := 0; pass < 2; pass++ {
		snapshot = hostDiskSnapshot{}
		raw, err := c.run(ctx, "host instance attachment", hostDiskArguments(command, "instances", target.Instance.ID, hostInstanceProjection))
		if err != nil {
			return HostDiskBinding{}, hostDiskSnapshot{}, err
		}
		if decodeHostDiskJSON(raw, &snapshot.Instance) != nil || !snapshot.Instance.matches(target) {
			return fail(ReadFailureIdentity)
		}
		for i, disk := range []HostDiskIdentity{target.Boot, target.Data} {
			raw, err = c.run(ctx, "host disk incarnation", hostDiskArguments(command, "disks", disk.ID, projection))
			if err != nil {
				return HostDiskBinding{}, hostDiskSnapshot{}, err
			}
			var destination any = &snapshot.Disks[i]
			if !capacity {
				destination = &snapshot.Disks[i].hostDiskWire
			}
			if decodeHostDiskJSON(raw, destination) != nil || !snapshot.Disks[i].matches(target, disk) || !snapshot.Disks[i].validCapacity(target, capacity) {
				return fail(ReadFailureIdentity)
			}
		}
		encoded, err := json.Marshal(snapshot)
		if err != nil || pass == 1 && !bytes.Equal(prior, encoded) {
			return fail(ReadFailureIdentity)
		}
		prior = encoded
	}
	now := c.clock().UTC()
	if ctx.Err() != nil || now.Before(started) || !now.Before(until) {
		return fail(ReadFailureIdentity)
	}
	return HostDiskBinding{target: target, observedAt: started, validUntil: until}, snapshot, nil
}

const hostInstanceProjection = "id,name,selfLink,zone,creationTimestamp,status,disks[].source,disks[].deviceName,disks[].index,disks[].boot,disks[].autoDelete,disks[].interface,disks[].mode,disks[].type"
const hostDiskProjection = "id,name,selfLink,zone,creationTimestamp,status,users"

func hostDiskArguments(c commandContext, collection, id, projection string) []string {
	args := globalArguments(c, "compute", collection, "describe", id)
	return append(args, "--zone="+c.zone, "--format=json("+projection+")")
}

type hostComputeWire struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	SelfLink string `json:"selfLink"`
	Zone     string `json:"zone"`
	Created  string `json:"creationTimestamp"`
	Status   string `json:"status"`
}
type hostAttachmentWire struct {
	Source     string `json:"source"`
	Device     string `json:"deviceName"`
	Index      *int   `json:"index"`
	Boot       *bool  `json:"boot"`
	AutoDelete *bool  `json:"autoDelete"`
	Interface  string `json:"interface"`
	Mode       string `json:"mode"`
	Type       string `json:"type"`
}
type hostInstanceWire struct {
	hostComputeWire
	Disks []hostAttachmentWire `json:"disks"`
}
type hostDiskWire struct {
	hostComputeWire
	Users []string `json:"users"`
}
type hostDiskSnapshot struct {
	Instance hostInstanceWire
	Disks    [2]hostDiskCapacityWire
}

func hostComputePath(t HostDiskTarget, collection, name string) string {
	return "projects/" + t.Project + "/zones/" + t.Zone + "/" + collection + "/" + name
}
func (w hostComputeWire) matches(t HostDiskTarget, id ComputeIdentity, collection, status string) bool {
	created, err := time.Parse(time.RFC3339Nano, w.Created)
	return err == nil && created.Equal(id.CreatedAt) && w.ID == id.ID && w.Name == id.Name && w.Status == status && computeSelfLinkMatches(w.SelfLink, hostComputePath(t, collection, id.Name)) && computeSelfLinkMatches(w.Zone, "projects/"+t.Project+"/zones/"+t.Zone)
}
func (w hostInstanceWire) matches(t HostDiskTarget) bool {
	return w.matchesPowerState(t, "RUNNING")
}

// The stopped-state form is only for provider power readback. It must not mint
// a HostDiskBinding, which continues to require a running guest.
func (w hostInstanceWire) matchesPowerState(t HostDiskTarget, state string) bool {
	if (state != "RUNNING" && state != "TERMINATED") ||
		!w.hostComputeWire.matches(t, t.Instance, "instances", state) || len(w.Disks) != 2 {
		return false
	}
	seen := [2]bool{}
	for _, d := range w.Disks {
		if d.Index == nil || *d.Index < 0 || *d.Index > 1 || seen[*d.Index] || d.Boot == nil || d.AutoDelete == nil || *d.AutoDelete || *d.Boot != (*d.Index == 0) || d.Interface != "SCSI" || d.Mode != "READ_WRITE" || d.Type != "PERSISTENT" {
			return false
		}
		seen[*d.Index] = true
		expected := t.Boot
		if *d.Index == 1 {
			expected = t.Data
		}
		if d.Device != expected.Device || !computeSelfLinkMatches(d.Source, hostComputePath(t, "disks", expected.Name)) {
			return false
		}
	}
	return seen[0] && seen[1]
}
func (w hostDiskWire) matches(t HostDiskTarget, d HostDiskIdentity) bool {
	return w.hostComputeWire.matches(t, d.ComputeIdentity, "disks", "READY") && len(w.Users) == 1 && computeSelfLinkMatches(w.Users[0], hostComputePath(t, "instances", t.Instance.Name))
}

func decodeHostDiskJSON(raw []byte, target any) error {
	if err := decodeNetworkProviderJSON(raw, target); err != nil {
		return err
	}
	// encoding/json admits case-insensitive spellings. Provider projections use
	// exact field names; reject aliases even when no duplicate is present.
	var value any
	if json.Unmarshal(raw, &value) != nil || !hostDiskKeys(value) {
		return errInvalidJSON
	}
	return nil
}
func hostDiskKeys(value any) bool {
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			switch key {
			case "id", "name", "selfLink", "zone", "creationTimestamp", "status", "disks", "source", "deviceName", "index", "boot", "autoDelete", "interface", "mode", "type", "users", "serviceAccounts", "email", "scopes", "sizeGb":
			default:
				return false
			}
			if !hostDiskKeys(child) {
				return false
			}
		}
	case []any:
		for _, child := range v {
			if !hostDiskKeys(child) {
				return false
			}
		}
	}
	return true
}
