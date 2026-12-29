// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

// requireBackupSchedulerLocation consumes the provider's complete, automatically
// paginated location listing. No filter, limit or fixed regional allowlist may
// substitute for provider capability discovery. A denied or malformed listing
// is not evidence that the configured region is supported.
func requireBackupSchedulerLocation(raw []byte, region string) error {
	var rows []struct {
		LocationID string `json:"locationId"`
	}
	if !runRegionPattern.MatchString(region) || !backupAuditExactJSON(raw, "locationId") || decodeNetworkProviderJSON(raw, &rows) != nil || len(rows) == 0 || len(rows) > 1024 {
		return errBackupDeny
	}
	seen := make(map[string]bool, len(rows))
	for _, row := range rows {
		if !runRegionPattern.MatchString(row.LocationID) || seen[row.LocationID] {
			return errBackupDeny
		}
		seen[row.LocationID] = true
	}
	if !seen[region] {
		return errBackupDeny
	}
	return nil
}
