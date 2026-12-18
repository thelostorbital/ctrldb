// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/bootreview"
	"github.com/thelostorbital/ctrldb/internal/config"
)

// BootImageRequest derives selectors exclusively from the validated manifest.
func BootImageRequest(c config.ProvisioningConfiguration, account string) (bootreview.ImageRequest, error) {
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
		return bootreview.ImageRequest{}, rejected("image selectors")
	}
	boot := wire.Spec.Host.BootDisk
	return bootreview.ImageRequest{Account: account, Project: c.Project(), ImageProject: boot.ImageProject, Family: boot.ImageFamily, BootDiskGiB: boot.SizeGiB}, nil
}
