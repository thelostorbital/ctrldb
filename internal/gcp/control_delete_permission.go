// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	_ "embed"

	"github.com/thelostorbital/ctrldb/internal/control"
)

//go:embed control_delete_permission.py
var sdkControlDeletePermissionProgram string

// This reader tests only the authenticated caller's permission on the exact
// deployment lock name. It neither deletes an object nor evaluates another
// principal, and an absent permission does not prove an explicit IAM deny.
// This is a permission preflight, not authorization: conditional lock writes
// still require reviewed authority and are independently enforced by Storage.
// https://developers.google.com/resources/api-libraries/documentation/storage/v1/python/latest/storage_v1.objects.html
type sdkControlDeletePermissionTarget struct {
	Account       string `json:"account"`
	Project       string `json:"project"`
	ProjectNumber string `json:"projectNumber"`
	Bucket        string `json:"bucket"`
	Environment   string `json:"environment"`
}

func (t sdkControlDeletePermissionTarget) valid() bool {
	_, err := control.LockObjectName(t.Environment)
	return err == nil && iamHumanAccountPattern.MatchString(t.Account) && runProjectPattern.MatchString(t.Project) && iamUniqueIDPattern.MatchString(t.ProjectNumber) && storageBucketNamePattern.MatchString(t.Bucket)
}

type controlDeletePermission struct {
	Target   sdkControlDeletePermissionTarget `json:"target"`
	Response struct {
		Kind        string   `json:"kind"`
		Permissions []string `json:"permissions"`
	} `json:"response"`
}

func parseControlDeletePermission(raw []byte, target sdkControlDeletePermissionTarget) (controlDeletePermission, error) {
	var v controlDeletePermission
	if !target.valid() || len(raw) > 4096 || decodeProviderJSON(raw, &v, false) != nil || !backupAuditExactJSON(raw, "target account project projectNumber bucket environment response kind permissions") || v.Target != target || v.Response.Kind != "storage#testIamPermissionsResponse" || len(v.Response.Permissions) != 1 || v.Response.Permissions[0] != "storage.objects.delete" {
		return controlDeletePermission{}, errBackupDeny
	}
	return v, nil
}

func (r backupAccessReader) readControlDeletePermission(ctx context.Context, target sdkControlDeletePermissionTarget) (controlDeletePermission, error) {
	if r.client == nil || ctx == nil || ctx.Err() != nil || !target.valid() || target.Account != r.common.account || target.Project != r.common.project || target.ProjectNumber != r.common.projectNumber {
		return controlDeletePermission{}, errBackupDeny
	}
	if r.client.googleIdentity != nil {
		return r.readGoogleControlDeletePermission(ctx, target)
	}
	// Read afresh: this is authoritative Storage evidence, not a reinterpretation
	// of an unknown Policy Troubleshooter decision or an earlier permission.
	raw, err := r.client.boundary.runSDKControlDeletePermission(ctx, r.request, r.runtime, target)
	if err != nil || raw.Stderr.String() != "" || ctx.Err() != nil {
		return controlDeletePermission{}, errBackupDeny
	}
	return parseControlDeletePermission(raw.Stdout, target)
}
