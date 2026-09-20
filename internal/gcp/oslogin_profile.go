// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strconv"
	"time"
)

// OSLoginIdentity is a fresh account-profile observation, not permission to log
// in, an SSH key grant, VM custody, or a project-specific POSIX provisioning
// proof. The SDK's describe-profile operation does not pass projectId to the
// profile API; Project binds the independently verified credential context.
type OSLoginIdentity struct {
	account, project, userID, username, digest string
	uid, gid                                   uint32
	observedAt, validUntil                     time.Time
}

func (v OSLoginIdentity) Username() string { return v.username }
func (v OSLoginIdentity) UID() uint32      { return v.uid }
func (v OSLoginIdentity) GID() uint32      { return v.gid }
func (v OSLoginIdentity) SHA256() string   { return v.digest }
func (v OSLoginIdentity) FreshFor(account, project string, now time.Time) bool {
	return v.digest != "" && v.account == account && v.project == project && !now.Before(v.observedAt) && now.Before(v.validUntil)
}

var osloginUserID = regexp.MustCompile(`^[1-9][0-9]{9,31}$`)
var osloginUsername = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,63}$`)

type osloginProfileWire struct {
	Name          string `json:"name"`
	PosixAccounts []struct {
		AccountID           string `json:"accountId,omitempty"`
		Gecos               string `json:"gecos,omitempty"`
		GID                 string `json:"gid"`
		HomeDirectory       string `json:"homeDirectory,omitempty"`
		Name                string `json:"name,omitempty"`
		OperatingSystemType string `json:"operatingSystemType"`
		Primary             bool   `json:"primary"`
		Shell               string `json:"shell,omitempty"`
		SystemID            string `json:"systemId,omitempty"`
		UID                 string `json:"uid"`
		Username            string `json:"username"`
	} `json:"posixAccounts"`
}

func parseOSLoginProfile(raw []byte) (osloginProfileWire, []byte, error) {
	var w osloginProfileWire
	if len(raw) > 64<<10 {
		return w, nil, errInvalidJSON
	}
	var fields any
	if json.Unmarshal(raw, &fields) != nil || osloginContainsNull(fields) {
		return w, nil, errInvalidJSON
	}
	if decodeStrictJSON(raw, &w) != nil || !osloginUserID.MatchString(w.Name) || len(w.PosixAccounts) != 1 {
		return w, nil, errInvalidJSON
	}
	a := w.PosixAccounts[0]
	if !a.Primary || a.OperatingSystemType != "LINUX" || a.SystemID != "" || !osloginUsername.MatchString(a.Username) {
		return w, nil, errInvalidJSON
	}
	for _, v := range []string{a.UID, a.GID} {
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil || (n == 0 || n == 1<<32-1) || strconv.FormatUint(n, 10) != v {
			return w, nil, errInvalidJSON
		}
	}
	encoded, err := json.Marshal(w)
	return w, encoded, err
}

// ObserveOSLoginProfile reads no stored SSH keys. It requires exactly one
// unambiguous primary Linux account and repeats the profile to detect drift.
func (c *ReadClient) ObserveOSLoginProfile(ctx context.Context, account, project string) (OSLoginIdentity, error) {
	fail := func() (OSLoginIdentity, error) {
		return OSLoginIdentity{}, &ReadError{kind: ReadFailureIdentity, source: "OS Login profile is missing, ambiguous or changed"}
	}
	if c == nil || c.boundary == nil || c.clock == nil || ctx == nil || ctx.Err() != nil || c.evidenceTTL <= 0 || !iamHumanAccountPattern.MatchString(account) || !runProjectPattern.MatchString(project) {
		return fail()
	}
	start := c.clock().UTC()
	if start.IsZero() {
		return fail()
	}
	ttl := min(c.evidenceTTL, time.Minute)
	until := start.Add(ttl)
	ctx, cancel := context.WithTimeout(ctx, ttl)
	defer cancel()
	common, _, err := c.readIdentity(ctx, commandContext{account: account, project: project})
	if err != nil {
		return OSLoginIdentity{}, err
	}
	var previous []byte
	var wire osloginProfileWire
	for pass := 0; pass < 2; pass++ {
		raw, err := c.run(ctx, "OS Login POSIX profile", globalArguments(common, "compute", "os-login", "describe-profile", "--format=json(name,posixAccounts)"))
		if err != nil {
			return OSLoginIdentity{}, err
		}
		parsed, encoded, err := parseOSLoginProfile(raw)
		if err != nil || pass > 0 && !bytes.Equal(previous, encoded) {
			return fail()
		}
		wire = parsed
		previous = encoded
	}
	now := c.clock().UTC()
	if ctx.Err() != nil || now.Before(start) || !now.Before(until) {
		return fail()
	}
	a := wire.PosixAccounts[0]
	uid, _ := strconv.ParseUint(a.UID, 10, 32)
	gid, _ := strconv.ParseUint(a.GID, 10, 32)
	bound, _ := json.Marshal(struct {
		Account, Project string
		Profile          json.RawMessage
	}{account, project, previous})
	sum := sha256.Sum256(bound)
	return OSLoginIdentity{account, project, wire.Name, a.Username, hex.EncodeToString(sum[:]), uint32(uid), uint32(gid), start, until}, nil
}

func osloginContainsNull(value any) bool {
	switch v := value.(type) {
	case nil:
		return true
	case map[string]any:
		for _, item := range v {
			if osloginContainsNull(item) {
				return true
			}
		}
	case []any:
		for _, item := range v {
			if osloginContainsNull(item) {
				return true
			}
		}
	}
	return false
}
