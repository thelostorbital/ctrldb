// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"golang.org/x/crypto/ssh"
)

// BootstrapHostKeyTarget must be bound to the original creation receipt and
// reviewed first-boot producer. Names and nonce alone do not prove ownership.
type BootstrapHostKeyTarget struct {
	Account, Project, Zone, InstanceID, Name, Nonce string
	CreatedAt                                       time.Time
}

// BootstrapHostKeyObservation establishes where and when bytes were observed,
// not that the guest producer was trusted. The caller must separately verify
// trusted first-boot installation, absence of untrusted workloads, and custody.
type BootstrapHostKeyObservation struct {
	target                 BootstrapHostKeyTarget
	public                 []byte
	observedAt, validUntil time.Time
}

func (v BootstrapHostKeyObservation) FreshFor(t BootstrapHostKeyTarget, now time.Time) bool {
	return len(v.public) > 0 && v.target == t && !now.Before(v.observedAt) && now.Before(v.validUntil)
}
func (v BootstrapHostKeyObservation) PublicKey() (ssh.PublicKey, error) {
	return ssh.ParsePublicKey(bytes.Clone(v.public))
}

type bootstrapSerialWire struct {
	Contents string `json:"contents"`
	Start    string `json:"start"`
	Next     string `json:"next"`
}

func parseBootstrapSerial(raw []byte) ([]byte, error) {
	var fields map[string]json.RawMessage
	if len(raw) > 8192 || decodeVersionJSON(raw, &fields) != nil || len(fields) != 3 || fields["contents"] == nil || fields["start"] == nil || fields["next"] == nil {
		return nil, errInvalidJSON
	}
	var w bootstrapSerialWire
	if decodeVersionJSON(raw, &w) != nil || w.Start != "0" || len(w.Contents) == 0 || len(w.Contents) > 1024 || w.Next != strconv.Itoa(len(w.Contents)) {
		return nil, errInvalidJSON
	}
	return []byte(w.Contents), nil
}

type bootstrapInstanceWire struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Created string `json:"creationTimestamp"`
	Status  string `json:"status"`
}

func parseBootstrapInstance(raw []byte, t BootstrapHostKeyTarget) error {
	var fields map[string]json.RawMessage
	if len(raw) > 4096 || decodeVersionJSON(raw, &fields) != nil || len(fields) != 4 || fields["id"] == nil || fields["name"] == nil || fields["creationTimestamp"] == nil || fields["status"] == nil {
		return errInvalidJSON
	}
	var w bootstrapInstanceWire
	if decodeVersionJSON(raw, &w) != nil {
		return errInvalidJSON
	}
	created, err := time.Parse(time.RFC3339Nano, w.Created)
	if err != nil || !created.Equal(t.CreatedAt) || w.ID != t.InstanceID || w.Name != t.Name || w.Status != "RUNNING" {
		return errInvalidJSON
	}
	return nil
}

// ObserveBootstrapHostKey reads only serial port 4 from offset zero, twice,
// bracketed by original numeric-ID instance checks. It refuses any discarded
// prefix, missing bytes, changing record, or malformed key. There is no name
// fallback, metadata mutation, SSH connection, or automatic polling/retry.
func (c *ReadClient) ObserveBootstrapHostKey(ctx context.Context, t BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error) {
	fail := func() (BootstrapHostKeyObservation, error) {
		return BootstrapHostKeyObservation{}, &ReadError{kind: ReadFailureIdentity, source: "bootstrap serial host key is incomplete or changed"}
	}
	id, err := strconv.ParseUint(t.InstanceID, 10, 64)
	if c == nil || c.boundary == nil || c.clock == nil || c.evidenceTTL <= 0 || ctx == nil || ctx.Err() != nil || err != nil || id == 0 || strconv.FormatUint(id, 10) != t.InstanceID || !accountPattern.MatchString(t.Account) || !runProjectPattern.MatchString(t.Project) || !runZonePattern.MatchString(t.Zone) || !networkNamePattern.MatchString(t.Name) || !iamSHA256Pattern.MatchString(t.Nonce) || t.CreatedAt.IsZero() {
		return fail()
	}
	start := c.clock().UTC()
	if start.IsZero() || t.CreatedAt.After(start) {
		return fail()
	}
	ttl := min(c.evidenceTTL, time.Minute)
	until := start.Add(ttl)
	ctx, cancel := context.WithTimeout(ctx, ttl)
	defer cancel()
	common, _, err := c.readIdentity(ctx, commandContext{account: t.Account, project: t.Project, zone: t.Zone})
	if err != nil {
		return BootstrapHostKeyObservation{}, err
	}
	instanceArgs := append(globalArguments(common, "compute", "instances", "describe", t.InstanceID), "--zone="+t.Zone, "--format=json(id,name,creationTimestamp,status)")
	serialArgs := append(globalArguments(common, "compute", "instances", "get-serial-port-output", t.InstanceID), "--zone="+t.Zone, "--port=4", "--start=0", "--format=json(contents,start,next)")
	var previous []byte
	for pass := 0; pass < 2; pass++ {
		raw, e := c.run(ctx, "bootstrap original instance", instanceArgs)
		if e != nil {
			return BootstrapHostKeyObservation{}, e
		}
		if parseBootstrapInstance(raw, t) != nil {
			return fail()
		}
		raw, e = c.run(ctx, "bootstrap serial port", serialArgs)
		if e != nil {
			return BootstrapHostKeyObservation{}, e
		}
		contents, e := parseBootstrapSerial(raw)
		if e != nil || pass > 0 && !bytes.Equal(previous, contents) {
			return fail()
		}
		previous = contents
	}
	raw, err := c.run(ctx, "bootstrap original instance after serial read", instanceArgs)
	if err != nil {
		return BootstrapHostKeyObservation{}, err
	}
	if parseBootstrapInstance(raw, t) != nil {
		return fail()
	}
	key, err := hosttransport.ParseBootstrapHostKey(previous, t.InstanceID, t.Nonce)
	now := c.clock().UTC()
	if err != nil || ctx.Err() != nil || now.Before(start) || !now.Before(until) {
		return fail()
	}
	return BootstrapHostKeyObservation{t, bytes.Clone(key.Marshal()), start, until}, nil
}
