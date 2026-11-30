// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import _ "embed"

// Retired legacy SDK programs. Production no longer embeds or runs them; the
// gcloud emulation still keys fixture replies by their text and runs them
// against fixture SDKs to answer the official clients in tests.
var (
	//go:embed address_insert.py
	addressInsertProgram string
	//go:embed address_permissions.py
	sdkAddressPermissionsProgram string
	//go:embed backup_deny_access.py
	sdkBackupDenyAccessProgram string
	//go:embed control_bucket_insert.py
	controlBucketInsertProgram string
	//go:embed backup_storage_insert.py
	backupStorageInsertProgram string
	//go:embed escrow_insert.py
	escrowInsertProgram string
	//go:embed deployment_lock_insert.py
	deploymentLockInsertProgram string
	//go:embed monitoring_insert.py
	monitoringInsertProgram string
	//go:embed service_usage_enable.py
	serviceUsageEnableProgram string
	//go:embed teardown_read.py
	sdkTeardownReadProgram string
	//go:embed disk_insert.py
	diskInsertProgram string
	//go:embed disk_label_iam.py
	sdkDiskLabelIAMProgram string
	//go:embed disk_resize.py
	diskResizeProgram string
	//go:embed firewall_insert.py
	firewallInsertProgram string
	//go:embed host_access_insert.py
	hostAccessInsertProgram string
	//go:embed iam_context.py
	sdkIAMContextProgram string
	//go:embed iam_context_batch.py
	sdkIAMContextBatchProgram string
	//go:embed identity_insert.py
	identityInsertProgram string
	//go:embed instance_insert.py
	instanceInsertProgram string
	//go:embed instance_power_id.py
	instancePowerIDProgram string
	//go:embed monitoring_channels.py
	sdkMonitoringChannelsProgram string
	//go:embed network_create_iam.py
	sdkNetworkCreateIAMProgram string
	//go:embed network_insert.py
	networkInsertProgram string
	//go:embed oslogin_certificate.py
	osloginCertificateProgram string
	//go:embed project_iam.py
	sdkProjectIAMProgram string
	//go:embed restore_storage.py
	sdkRestoreStorageProgram string
	//go:embed router_insert.py
	routerInsertProgram string
	//go:embed router_permissions.py
	sdkRouterPermissionsProgram string
	//go:embed subnet_insert.py
	subnetInsertProgram string
	//go:embed subnet_permissions.py
	sdkSubnetPermissionsProgram string
	//go:embed storage_sdk_records.py
	sdkRecordReadProgram string
	//go:embed bucket_name_inventory.py
	sdkBucketNameInventoryProgram string
	//go:embed control_delete_permission.py
	sdkControlDeletePermissionProgram string
	//go:embed monitoring_policies.py
	sdkMonitoringPoliciesProgram string
	//go:embed monitoring_published.py
	sdkMonitoringPublishedProgram string
	//go:embed service_usage_read.py
	sdkServiceUsageReadProgram string
	//go:embed deployment_status_read.py
	sdkDeploymentStatusProgram string
	//go:embed disk_delete_id.py
	diskDeleteIDProgram string
	//go:embed storage_transfer_read.py
	sdkStorageTransferReadProgram string
	//go:embed storage_transfer_write.py
	storageTransferWriteProgram string
	//go:embed identity_snapshot.py
	sdkIdentitySnapshotProgram string
	//go:embed disk_growth_storage.py
	sdkGrowthStorageProgram string
	//go:embed pricing_catalog.py
	sdkPricingCatalogProgram string
	//go:embed retention_storage.py
	sdkRetentionStorageProgram string
	//go:embed subnet_delete_id.py
	subnetDeleteIDProgram string
	//go:embed instance_delete_id.py
	instanceDeleteIDProgram string
	//go:embed network_delete_id.py
	networkDeleteIDProgram string
)
