// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/gcp"
)

// BootImageRequest derives selectors exclusively from the validated manifest.
func BootImageRequest(c config.ProvisioningConfiguration, account string) (gcp.BootImageRequest, error) {
	var wire struct {
		Spec struct {
			Host struct {
				BootDisk struct {
					ImageFamily  string `json:"imageFamily"`
					ImageProject string `json:"imageProject"`
					SizeGiB      int64  `json:"sizeGiB"`
				} `json:"bootDisk"`
			} `json:"host"`
		} `json:"spec"`
	}
	if c.Revision() == "" || !validReviewAccount(account) || json.Unmarshal(c.Manifest().JSON(), &wire) != nil {
		return gcp.BootImageRequest{}, rejected("image selectors")
	}
	boot := wire.Spec.Host.BootDisk
	return gcp.BootImageRequest{Account: account, Project: c.Project(), ImageProject: boot.ImageProject, Family: boot.ImageFamily, BootDiskGiB: boot.SizeGiB}, nil
}
