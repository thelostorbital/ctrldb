// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package host

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
)

// RenderProvisionedStack binds container inputs to a validated deployment
// manifest. It rejects unsupported pins/TLS profiles rather than silently
// replacing them with the bundled candidate. This is configuration generation,
// not installation authorization or a claim of runtime compatibility.
func RenderProvisionedStack(configuration config.ProvisioningConfiguration) (StackFiles, error) {
	var wire struct {
		Spec struct {
			Host struct {
				StackDir string `json:"stackDir"`
				DataDisk struct {
					Mount string `json:"mount"`
				} `json:"dataDisk"`
			} `json:"host"`
			MongoDB struct {
				ReplicaSet  string `json:"replicaSet"`
				MajorLine   string `json:"majorLine"`
				ImageDigest string `json:"imageDigest"`
				TLS         struct {
					Mode           string `json:"mode"`
					CAKind         string `json:"caKind"`
					ClientCerts    string `json:"clientCerts"`
					ServerCertDays int    `json:"serverCertDays"`
					AutoRenew      struct {
						ACME bool `json:"acme"`
					} `json:"autoRenew"`
				} `json:"tls"`
			} `json:"mongodb"`
			PBM struct {
				Version     string `json:"version"`
				ImageDigest string `json:"imageDigest"`
			} `json:"pbm"`
		} `json:"spec"`
	}
	// Reconstruct the immutable configuration to reject the zero value and ensure
	// this path cannot bypass complete schema/provisioning validation.
	checked, err := config.ProvisioningConfigurationFromManifest(configuration.Manifest())
	if err != nil || checked.Revision() != configuration.Revision() {
		return StackFiles{}, errors.New("invalid host provisioning configuration")
	}
	if err := json.Unmarshal(checked.Manifest().JSON(), &wire); err != nil {
		return StackFiles{}, errors.New("invalid host manifest projection")
	}
	mongo := wire.Spec.MongoDB
	pbm := wire.Spec.PBM
	if mongo.MajorLine != "8.0" || mongo.ImageDigest != strings.SplitN(MongoImage, "@", 2)[1] || pbm.Version != "2.15.0" || pbm.ImageDigest != strings.SplitN(PBMImage, "@", 2)[1] {
		return StackFiles{}, errors.New("host image pins do not match the bundled candidate")
	}
	tls := mongo.TLS
	if tls.Mode != "requireTLS" || tls.CAKind != "private" || (tls.ClientCerts != "optional" && tls.ClientCerts != "disabled") || tls.ServerCertDays < 1 || tls.ServerCertDays > 90 || tls.AutoRenew.ACME {
		return StackFiles{}, errors.New("unsupported host TLS profile")
	}
	layout, err := hostlayout.New(wire.Spec.Host.StackDir, wire.Spec.Host.DataDisk.Mount)
	if err != nil {
		return StackFiles{}, err
	}
	address, err := netip.ParseAddr(checked.PrivateAddress())
	if err != nil {
		return StackFiles{}, errors.New("invalid private host address")
	}
	return RenderStack(address, mongo.ReplicaSet, layout)
}
