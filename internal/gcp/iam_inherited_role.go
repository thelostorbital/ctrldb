// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var errInheritedRole = errors.New("inherited IAM role unavailable or ambiguous")

// Read-only predefined-role metadata also contains underscore and domain-qualified
// permission names. Do not relax the separate custom-role mutation catalog.
var inheritedPermissionPattern = regexp.MustCompile(`^[a-z][a-z0-9-]*(?:[./][A-Za-z][A-Za-z0-9_-]*){2,}$`)

// inheritedRoleArguments distinguishes global predefined roles from scoped
// custom roles. gcloud rejects a project flag for a predefined role. Organization
// roles must belong to an independently observed ancestor organization.
func inheritedRoleArguments(common commandContext, name, organization string) ([]string, error) {
	if !accountPattern.MatchString(common.account) || !iamProjectIDPattern.MatchString(common.project) || !iamRoleNamePattern.MatchString(name) {
		return nil, errInheritedRole
	}
	parts := strings.Split(name, "/")
	organizationID, organizationErr := strconv.ParseUint(organization, 10, 64)
	args := []string{"iam", "roles", "describe"}
	switch {
	case len(parts) == 2 && parts[0] == "roles":
		args = append(args, name)
	case len(parts) == 4 && parts[0] == "projects" && parts[1] == common.project && parts[2] == "roles":
		args = append(args, parts[3], "--project="+common.project)
	case len(parts) == 4 && parts[0] == "organizations" && parts[1] == organization && parts[2] == "roles" && organizationErr == nil && organizationID > 0 && strconv.FormatUint(organizationID, 10) == organization:
		args = append(args, parts[3], "--organization="+organization)
	default:
		return nil, errInheritedRole
	}
	return append(args, "--account="+common.account, "--quiet", "--verbosity=error", "--format=json"), nil
}

// parseInheritedRole retains the complete permission set, not a hardcoded
// assumption about a role's name. Basic roles can contain thousands of entries.
// Null, folded keys, duplicate permissions, disabled/deleted roles and incomplete
// responses cannot be interpreted as absence of secret access.
func parseInheritedRole(raw []byte, name string) (IAMRoleObservation, error) {
	if len(raw) == 0 || len(raw) > 2<<20 || !iamRoleNamePattern.MatchString(name) {
		return IAMRoleObservation{}, errInheritedRole
	}
	var fields map[string]json.RawMessage
	if decodeNetworkProviderJSON(raw, &fields) != nil {
		return IAMRoleObservation{}, errInheritedRole
	}
	for key, value := range fields {
		switch key {
		case "name", "title", "description", "includedPermissions", "stage", "etag", "deleted":
		default:
			return IAMRoleObservation{}, errInheritedRole
		}
		if string(value) == "null" {
			return IAMRoleObservation{}, errInheritedRole
		}
	}
	var w iamRoleWire
	if decodeNetworkProviderJSON(raw, &w) != nil || w.Name != name || !iamEtagPattern.MatchString(w.Etag) || w.Deleted || len(w.IncludedPermissions) == 0 || len(w.IncludedPermissions) > 20000 {
		return IAMRoleObservation{}, errInheritedRole
	}
	if w.Stage != "GA" && w.Stage != "BETA" && w.Stage != "ALPHA" {
		return IAMRoleObservation{}, errInheritedRole
	}
	permissions := append([]string(nil), w.IncludedPermissions...)
	sort.Strings(permissions)
	for i, p := range permissions {
		if len(p) > 256 || !inheritedPermissionPattern.MatchString(p) || (i > 0 && permissions[i-1] == p) {
			return IAMRoleObservation{}, errInheritedRole
		}
	}
	return IAMRoleObservation{Name: w.Name, Title: w.Title, Description: w.Description, Permissions: permissions, Stage: w.Stage, Etag: w.Etag}, nil
}

// readInheritedRole is read-only and grants no mutation authority. Consumers
// must bracket ancestry/policy/role snapshots and evaluate every bound role;
// this individual read alone cannot prove absence of inherited readers.
func (c *ReadClient) readInheritedRole(ctx context.Context, common commandContext, name, organization string) (IAMRoleObservation, error) {
	if c == nil || c.boundary == nil || ctx == nil || ctx.Err() != nil {
		return IAMRoleObservation{}, errInheritedRole
	}
	if c.googleIdentity != nil {
		return c.googleInheritedRole(ctx, common, name, organization)
	}
	args, err := inheritedRoleArguments(common, name, organization)
	if err != nil {
		return IAMRoleObservation{}, err
	}
	raw, err := c.run(ctx, "InheritedIAMRole", args)
	if err != nil {
		return IAMRoleObservation{}, err
	}
	return parseInheritedRole(raw, name)
}
