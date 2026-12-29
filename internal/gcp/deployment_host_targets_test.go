// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

func TestHostSessionTargetsPreserveOriginalDiskIdentityAndDevices(t *testing.T) {
	for _, fault := range []string{"none", "missing-host", "missing-vm", "missing-boot", "missing-data", "malformed-disk"} {
		t.Run(fault, func(t *testing.T) {
			want, instance, boot, data := hostDiskFixture(t)
			want.Boot.Device = want.Instance.Name + "-boot"
			writer := IAMServiceAccountObservation{Email: "db-host@example-project.iam.gserviceaccount.com", Name: "projects/example-project/serviceAccounts/123456", ProjectID: want.Project, UniqueID: "123456", Etag: "AQAB"}
			p := &approvedPrivateNetwork{
				identities:          map[string]provisionedIdentityWire{"host-identity": {IAMServiceAccountObservation: writer}},
				instanceTarget:      sdkInstanceInsertTarget{Project: want.Project, Zone: want.Zone},
				instanceObservation: instanceInsertionObservation{identity: want.Instance, instance: []byte(instance)},
				hostInstaller:       &deploymentHostInstaller{inputs: provision.HostBootstrapInputs{Instance: want.Instance.Name, DataDevice: want.Data.Device}},
				disks:               map[string]deploymentDiskResult{},
			}
			for kind, raw := range map[string]string{"boot-disk": boot, "data-disk": data} {
				record, err := json.Marshal(struct{ Disk json.RawMessage }{json.RawMessage(raw)})
				if err != nil {
					t.Fatal(err)
				}
				p.disks[kind] = deploymentDiskResult{observation: diskInsertionObservation{disk: ProvisionedDiskObservation{data: record}}}
			}
			switch fault {
			case "missing-host":
				delete(p.identities, "host-identity")
			case "missing-vm":
				p.instanceObservation.instance = nil
			case "missing-boot":
				delete(p.disks, "boot-disk")
			case "missing-data":
				delete(p.disks, "data-disk")
			case "malformed-disk":
				p.disks["data-disk"] = deploymentDiskResult{observation: diskInsertionObservation{disk: ProvisionedDiskObservation{data: []byte(`{"Disk":{"creationTimestamp":"invalid"}}`)}}}
			}
			got, actualWriter, err := p.hostSessionTargets(want.Account)
			if fault != "none" {
				if err == nil || got != (HostDiskTarget{}) || actualWriter != (IAMServiceAccountObservation{}) {
					t.Fatal("incomplete original custody accepted", got, actualWriter, err)
				}
				return
			}
			if err != nil || got != want || actualWriter != writer || !validHostDiskTarget(got, fixedClock()) {
				t.Fatal("original disk bindings lost", got, want, actualWriter, err)
			}
		})
	}
}
