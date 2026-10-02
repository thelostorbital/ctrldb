// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

// This is the production deployment sequence, not the legacy test-harness
// T1-T8 sequence. Summaries are review data, never executable command strings.
func deploymentSteps() []Step {
	steps := []Step{
		{ID: "audit-create", Targets: []string{"audit"}, Action: "create audit storage with durable original-incarnation receipt", Verification: "original insertion and independently observed identity match"},
		{ID: "control-and-lock", Targets: []string{"control", "audit"}, Action: "create control storage and elect one continuously held environment owner", Verification: "durable ownership and generation-conditioned lock are verified"},
		{ID: "audit-retention", Targets: []string{"audit", "control"}, Action: "apply the reviewed irreversible audit-retention policy under ownership", Verification: "original bucket identity and exact locked retention are verified"},
		{ID: "deployment-apis", Targets: []string{"control", "audit"}, Action: "enable only reviewed missing deployment APIs", Verification: "provider operations finish and APIs are independently observed enabled"},
		{ID: "host-identity", Targets: []string{"host-identity", "transfer-identity"}, Action: "create separate keyless host and DR transfer identities with least-privilege permissions", Verification: "original identity and exact IAM policy changes are verified"},
		{ID: "private-network", Targets: []string{"network", "subnet", "restore-subnet", "router", "nat", "admin-firewall", "address"}, Action: "create custom VPC, separated subnets, bounded egress and IAP SSH access", Verification: "private addressing, exact firewall scope and original creation identities match"},
		{ID: "backup-storage", Targets: []string{"backup", "dr-backup", "host-identity", "transfer-identity"}, Action: "create protected backup storage and independent versioned recovery copy", Verification: "protection, least-privilege IAM and independent destination are verified"},
		{ID: "private-compute", Targets: []string{"data-disk", "boot-disk", "instance", "address", "host-identity"}, Action: "create pinned private VM with protected non-auto-delete disks", Verification: "no external IP; original VM/disks, OS Login and protection settings match"},
		{ID: "secure-host-stack", Targets: []string{"instance", "data-disk", "backup", "host-read-role", "host-identity"}, Action: "grant exact host reads, install pinned executor, format only the original new blank data disk as XFS with a persistent UUID mount, and configure TLS, secret escrow, MongoDB and PBM", Verification: "original attachment, XFS UUID, mount and reboot unit match; TLS/authentication, private primary, image pins and host controls pass"},
		{ID: "backup-and-pitr", Targets: []string{"instance", "backup", "dr-backup", "transfer-identity"}, Action: "configure persistent base-backup/PITR scheduling and independent copy", Verification: "base backup, PITR continuity and recovery copy verified with CLI offline"},
		{ID: "monitoring", Targets: []string{"instance"}, Action: "configure health, disk, certificate and backup alerts", Verification: "configured alert channel receives a synthetic failure"},
		{ID: "application-access", Targets: []string{"instance", "application-firewall"}, Action: "grant only declared private application access and scoped database credentials", Verification: "TLS application read/write succeeds and unauthorized access fails"},
		{ID: "recovery-proof", Targets: []string{"restore-subnet", "backup", "dr-backup"}, Action: "restore base backup and PITR to separately owned temporary targets", Verification: "synthetic data and recovery time recorded; temporary targets safely removed"},
		{ID: "finalize", Targets: []string{"audit", "control"}, Action: "persist inventory/runbook, prove quiescence and durably release ownership", Verification: "terminal operation record and exclusive lock release are read back"},
	}
	for index := range steps {
		steps[index].After = []string{}
		if index > 0 {
			steps[index].After = []string{steps[index-1].ID}
		}
	}
	return steps
}
