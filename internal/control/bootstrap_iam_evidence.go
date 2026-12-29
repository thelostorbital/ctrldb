// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"regexp"
	"strings"
)

// BootstrapServiceAccountCreationV1 preserves the numeric identity returned by
// a successful create, even if subsequent verification fails. It is recovery
// evidence, not deletion authorization. IAM does not return a creation time or
// long-running operation for this synchronous call; neither is invented here.
type BootstrapServiceAccountCreationV1 struct {
	UniqueID string `json:"uniqueId"`
}

var serviceAccountIncarnationPattern = regexp.MustCompile(`^[1-9][0-9]{0,31}$`)
var serviceAccountLocalNamePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)

func validServiceAccountCreation(resource BootstrapResultResourceV1, project string) bool {
	evidence := resource.ServiceAccountCreation
	if evidence == nil {
		return true // Earlier records carry no original-incarnation evidence.
	}
	prefix, suffix := "projects/"+project+"/serviceAccounts/", "@"+project+".iam.gserviceaccount.com"
	name := strings.TrimSuffix(strings.TrimPrefix(resource.ProviderID, prefix), suffix)
	return resource.NetworkCreation == nil &&
		(resource.Outcome == ResultCreated || resource.Outcome == ResultUnknown || resource.Outcome == ResultConflict) &&
		resource.ProviderID == prefix+name+suffix && serviceAccountLocalNamePattern.MatchString(name) &&
		serviceAccountIncarnationPattern.MatchString(evidence.UniqueID)
}
