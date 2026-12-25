// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"regexp"
	"strings"
)

var (
	permissionBucketNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$`)
	permissionObjectNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,511}$`)
)

// PermissionResourceContextMatches validates policy lookup and condition context.
// It does not grant admission: callers must also match the sealed catalogue.
// Storage objects do not accept an object fullResourceName in Policy
// Troubleshooter. IAM lookup is on their exact bucket, while name/type/service
// in conditionContext identify the exact object. No other parent substitution
// is accepted. Legacy identical tuples remain readable and fail at the provider
// if unsupported; they are never silently rewritten.
func PermissionResourceContextMatches(requirement PermissionRequirement) bool {
	if requirement.FullResourceName == "//"+requirement.ResourceService+"/"+requirement.ResourceName {
		return true
	}
	if requirement.ResourceService != "storage.googleapis.com" || requirement.ResourceType != "storage.googleapis.com/Object" ||
		!strings.HasPrefix(requirement.Permission, "storage.objects.") || !strings.HasPrefix(requirement.ResourceName, "projects/_/buckets/") {
		return false
	}
	path := strings.TrimPrefix(requirement.ResourceName, "projects/_/buckets/")
	bucket, object, found := strings.Cut(path, "/objects/")
	return found && permissionBucketNamePattern.MatchString(bucket) && permissionObjectNamePattern.MatchString(object) &&
		!strings.Contains(object, "..") && !strings.Contains(object, "//") &&
		requirement.FullResourceName == "//storage.googleapis.com/projects/_/buckets/"+bucket
}
