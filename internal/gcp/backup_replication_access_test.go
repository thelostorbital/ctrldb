// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"strings"
	"testing"
)

func TestBackupReplicationPermissionMatrix(t *testing.T) {
	r := backupTransferFixture(t)
	for _, enabled := range []bool{false, true} {
		probes, err := backupReplicationProbes(r, "operator@example.invalid", enabled)
		if err != nil || len(probes) != 8 {
			t.Fatal("incomplete permission matrix", err)
		}
		seen := map[string]bool{}
		tokens, actAs, management, homeRun := 0, 0, 0, 0
		for _, p := range probes {
			key := p.Principal + "/" + p.Permission + "/" + p.Resource
			if seen[key] {
				t.Fatal("duplicate permission tuple")
			}
			seen[key] = true
			switch p.Permission {
			case "iam.serviceAccounts.getAccessToken":
				tokens++
				if p.Expected != backupAccessGranted || p.Resource != "//iam.googleapis.com/"+r.DR.Writer.Name {
					t.Fatal("token access targets wrong identity")
				}
				expectedSTS := "project-" + r.Home.ProjectNumber + "@storage-transfer-service.iam.gserviceaccount.com"
				expectedScheduler := "service-" + r.Home.ProjectNumber + "@gcp-sa-cloudscheduler.iam.gserviceaccount.com"
				if p.Principal != expectedSTS && p.Principal != expectedScheduler {
					t.Fatal("foreign service agent")
				}
			case "iam.serviceAccounts.actAs":
				actAs++
				if p.Principal != "operator@example.invalid" || p.Expected != backupAccessGranted {
					t.Fatal("wrong attaching operator")
				}
			case "storagetransfer.jobs.run":
				if p.Principal == r.Home.Writer.Email {
					homeRun++
					if p.Expected != backupAccessNoGrant {
						t.Fatal("host may run transfers")
					}
				} else {
					want := backupAccessNoGrant
					if enabled {
						want = backupAccessGranted
					}
					if p.Principal != r.DR.Writer.Email || p.Expected != want {
						t.Fatal("wrong run expectation")
					}
				}
			case "storagetransfer.jobs.create", "storagetransfer.jobs.update", "storagetransfer.jobs.delete":
				management++
				if p.Principal != r.DR.Writer.Email || p.Expected != backupAccessNoGrant {
					t.Fatal("transfer may manage jobs")
				}
			default:
				t.Fatal("unsupported permission")
			}
			if strings.HasPrefix(p.Permission, "storagetransfer.") && p.Resource != "//cloudresourcemanager.googleapis.com/projects/"+r.Home.Configuration.Project() {
				t.Fatal("wrong project scope")
			}
		}
		if tokens != 2 || actAs != 1 || management != 3 || homeRun != 1 {
			t.Fatal("missing authorization boundary")
		}
	}
	if _, err := backupReplicationProbes(r, "", true); err == nil {
		t.Fatal("missing operator accepted")
	}
}
