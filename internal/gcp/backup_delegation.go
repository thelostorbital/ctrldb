// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"
)

// BackupDelegationObservation describes the direct policy on the original
// transfer identity. It is not proof of inherited permissions, service-agent
// existence, successful token minting, or ownership of either identity.
type BackupDelegationObservation struct {
	TransferUniqueID, Etag, PolicySHA256 string
	ObservedAt                           time.Time
}

// TransferDelegationJSON renders only the two direct grants required by the
// fixed transfer profile. The operator may attach this service account; the
// project's Storage Transfer service agent may mint its credentials. Neither
// grant belongs on the project or a bucket. This is not mutation authority.
func TransferDelegationJSON(r BackupConfigurationRequest, operator string) ([]byte, error) {
	if validateBackupConfiguration(r) != nil || !accountPattern.MatchString(operator) {
		return nil, errBackupDeny
	}
	member := "user:" + operator
	if strings.HasSuffix(operator, ".gserviceaccount.com") {
		member = "serviceAccount:" + operator
	}
	return json.Marshal(map[string]any{
		"version": 1,
		"bindings": []map[string]any{
			{"role": "roles/iam.serviceAccountTokenCreator", "members": []string{"serviceAccount:project-" + r.Home.ProjectNumber + "@storage-transfer-service.iam.gserviceaccount.com"}},
			{"role": "roles/iam.serviceAccountUser", "members": []string{member}},
		},
	})
}

func compareBackupDelegation(raw []byte, r BackupConfigurationRequest, operator string, now time.Time) (BackupDelegationObservation, error) {
	desired, err := TransferDelegationJSON(r, operator)
	if err != nil || now.IsZero() || len(raw) > 64<<10 || !backupAllowExactKeys(raw) {
		return BackupDelegationObservation{}, errBackupDeny
	}
	var actual, expected backupAllowPolicy
	if decodeNetworkProviderJSON(raw, &actual) != nil || json.Unmarshal(desired, &expected) != nil || !iamEtagPattern.MatchString(actual.Etag) || len(actual.Bindings) != 2 || (actual.Version != nil && *actual.Version != 1 && *actual.Version != 3) {
		return BackupDelegationObservation{}, errBackupDeny
	}
	// Two exact, unconditional grants: broad/duplicate/conditional members fail.
	slices.SortFunc(actual.Bindings, func(a, b struct {
		Role    string   `json:"role"`
		Members []string `json:"members"`
	}) int {
		return strings.Compare(a.Role, b.Role)
	})
	for i, binding := range actual.Bindings {
		if binding.Role != expected.Bindings[i].Role || !slices.Equal(binding.Members, expected.Bindings[i].Members) {
			return BackupDelegationObservation{}, errBackupDeny
		}
	}
	canonical, err := json.Marshal(actual)
	if err != nil {
		return BackupDelegationObservation{}, errBackupDeny
	}
	return BackupDelegationObservation{r.DR.Writer.UniqueID, actual.Etag, backupHash(canonical), now.UTC()}, nil
}

func (client *ReadClient) readBackupDelegation(ctx context.Context, common commandContext, r BackupConfigurationRequest, operator string) (BackupDelegationObservation, error) {
	// Numeric target prevents resolving an email to a replacement identity.
	// Delegation is compared across observation brackets; do not reuse the
	// preceding policy while a long-running operation enables stable reads.
	if ctx != nil {
		ctx = withFreshReads(ctx)
	}
	var raw []byte
	var err error
	if client.googleIdentity != nil {
		raw, err = client.googleBackupDelegationPolicy(ctx, common, r.DR.Writer.UniqueID)
	} else {
		raw, err = client.run(ctx, "BackupTransferDelegation", globalArguments(common, "iam", "service-accounts", "get-iam-policy", r.DR.Writer.UniqueID, "--format=json"))
	}
	if err != nil {
		return BackupDelegationObservation{}, errBackupDeny
	}
	return compareBackupDelegation(raw, r, operator, client.clock().UTC())
}
