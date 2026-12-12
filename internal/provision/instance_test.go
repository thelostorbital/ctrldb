// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func TestInstanceRequestHasPrivateProtectedExplicitDependencies(t *testing.T) {
	r, _ := requestFixture(t)
	r.BootImage = diskImageFixture(t, r)
	plan, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	var wire planWire
	if json.Unmarshal(plan.JSON(), &wire) != nil || wire.InstanceRequest == nil {
		t.Fatal("instance request missing")
	}
	request := wire.InstanceRequest
	var body instanceInsertBody
	if json.Unmarshal(request.Body, &body) != nil {
		t.Fatal("instance body invalid")
	}
	if request.Project != r.Configuration.Project() || request.Zone != r.Configuration.Zone() || body.Name != r.Configuration.Instance() || body.CanIPForward || !body.DeletionProtection || len(body.Disks) != 2 || len(body.NetworkInterfaces) != 1 {
		t.Fatal("unsafe instance scope or shape")
	}
	for i, disk := range body.Disks {
		if disk.Boot != (i == 0) || disk.AutoDelete || disk.Type != "PERSISTENT" || disk.Mode != "READ_WRITE" || disk.Interface != "SCSI" || !strings.Contains(disk.Source, "/zones/"+request.Zone+"/disks/") {
			t.Fatal("unsafe disk attachment")
		}
	}
	nic := body.NetworkInterfaces[0]
	if nic.NetworkIP != r.Configuration.PrivateAddress() || nic.StackType != "IPV4_ONLY" || nic.AccessConfigs == nil || len(nic.AccessConfigs) != 0 {
		t.Fatal("external access or implicit addressing")
	}
	if len(body.ServiceAccounts) != 1 || body.ServiceAccounts[0].Email != r.Configuration.HostServiceAccount() || len(body.ServiceAccounts[0].Scopes) != 1 {
		t.Fatal("host identity changed")
	}
	if !body.Scheduling.AutomaticRestart || body.Scheduling.OnHostMaintenance != "MIGRATE" || body.Scheduling.Preemptible || body.Scheduling.ProvisioningModel != "STANDARD" || body.ReservationAffinity.ConsumeReservationType != "NO_RESERVATION" {
		t.Fatal("unsafe scheduling")
	}
	if !body.ShieldedInstanceConfig.SecureBoot || !body.ShieldedInstanceConfig.VTPM || !body.ShieldedInstanceConfig.Integrity {
		t.Fatal("shielded settings missing")
	}
	metadata := map[string]string{}
	for _, item := range body.Metadata.Items {
		metadata[item.Key] = item.Value
	}
	if len(metadata) != 5 || metadata["enable-oslogin"] != "TRUE" || metadata["block-project-ssh-keys"] != "TRUE" || metadata["serial-port-enable"] != "FALSE" || metadata["disable-legacy-endpoints"] != "TRUE" {
		t.Fatal("unsafe metadata")
	}
	announcement, err := bootAnnouncement(r.Configuration, r.Account, r.Inventory.Revision(), r.Now, r.HostExecutor.BootstrapSHA256)
	if err != nil || metadata["startup-script"] != announcement {
		t.Fatal("reviewed first-boot producer missing")
	}
	if len(request.DependsOn) != 7 || len(request.RequiredRevalidations) == 0 || wire.MutationReady {
		t.Fatal("unverified dependencies hidden")
	}
	if _, err := Parse(plan.JSON()); err != nil {
		t.Fatal(err)
	}
}
func TestInstancePlanRejectsRehashedProtectionAndNetworkEdits(t *testing.T) {
	r, _ := requestFixture(t)
	r.BootImage = diskImageFixture(t, r)
	plan, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range [][2]string{{" | /usr/bin/sha256sum -c --quiet -", ""}, {`"autoDelete":false`, `"autoDelete":true`}, {`"deletionProtection":true`, `"deletionProtection":false`}, {`"accessConfigs":[]`, `"accessConfigs":[{"type":"ONE_TO_ONE_NAT"}]`}, {`"enable-oslogin","value":"TRUE"`, `"enable-oslogin","value":"FALSE"`}} {
		var wire planWire
		if err := json.Unmarshal(plan.JSON(), &wire); err != nil {
			t.Fatal(err)
		}
		altered := strings.Replace(string(wire.InstanceRequest.Body), change[0], change[1], 1)
		if altered == string(wire.InstanceRequest.Body) {
			t.Fatal("test did not alter payload")
		}
		wire.InstanceRequest.Body = []byte(altered)
		wire.DocumentSHA256 = ""
		raw, err := json.Marshal(wire)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		wire.DocumentSHA256 = hex.EncodeToString(sum[:])
		raw, err = json.Marshal(wire)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(raw); err == nil {
			t.Fatal("rehashed unsafe instance accepted")
		}
	}
}
func TestInstanceRequestRejectsForeignOrReorderedDiskDependencies(t *testing.T) {
	r, _ := requestFixture(t)
	r.BootImage = diskImageFixture(t, r)
	for _, fault := range []string{"project", "zone", "order", "missing"} {
		disks, err := renderDiskRequests(r.Configuration, r.Account, r.BootImage, r.Now)
		if err != nil {
			t.Fatal(err)
		}
		switch fault {
		case "project":
			disks[0].Project = "foreign-project"
		case "zone":
			disks[0].Zone = "us-central1-b"
		case "order":
			disks[0], disks[1] = disks[1], disks[0]
		case "missing":
			disks = disks[:1]
		}
		if request, err := renderInstanceRequest(r.Configuration, disks); err == nil || request != nil {
			t.Fatal("unsafe dependencies accepted")
		}
	}
}

func TestInstanceTransportBodyRejectsPublicOrUnprotectedVM(t *testing.T) {
	r, _ := requestFixture(t)
	r.BootImage = diskImageFixture(t, r)
	plan, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	var wire planWire
	if json.Unmarshal(plan.JSON(), &wire) != nil || wire.InstanceRequest == nil {
		t.Fatal("reviewed VM request missing")
	}
	request := wire.InstanceRequest
	if !ValidateInstanceTransportBody(request.Project, request.Zone, request.Body) {
		t.Fatal("reviewed private VM rejected")
	}
	for name, mutate := range map[string]func(*instanceInsertBody){
		"implicit access config": func(b *instanceInsertBody) { b.NetworkInterfaces[0].AccessConfigs = nil },
		"malformed VM name":      func(b *instanceInsertBody) { b.Name = "ctrldb-example/other" },
		"malformed machine path": func(b *instanceInsertBody) { b.MachineType += "/other" },
		"malformed network path": func(b *instanceInsertBody) { b.NetworkInterfaces[0].Network += "/other" },
		"unmanaged VM":           func(b *instanceInsertBody) { b.Labels["managed-by"] = "foreign" },
		"public IP": func(b *instanceInsertBody) {
			b.NetworkInterfaces[0].AccessConfigs = []json.RawMessage{json.RawMessage(`{"type":"ONE_TO_ONE_NAT"}`)}
		},
		"public listener": func(b *instanceInsertBody) { b.CanIPForward = true },
		"unprotected VM":  func(b *instanceInsertBody) { b.DeletionProtection = false },
		"disk autodelete": func(b *instanceInsertBody) { b.Disks[1].AutoDelete = true },
		"foreign subnet": func(b *instanceInsertBody) {
			b.NetworkInterfaces[0].Subnetwork = "projects/foreign-project/regions/us-central1/subnetworks/example"
		},
		"external address": func(b *instanceInsertBody) { b.NetworkInterfaces[0].NetworkIP = "8.8.8.8" },
		"weak host":        func(b *instanceInsertBody) { b.ShieldedInstanceConfig.SecureBoot = false },
		"boot script":      func(b *instanceInsertBody) { b.Metadata.Items[4].Value = "curl example.invalid" },
	} {
		t.Run(name, func(t *testing.T) {
			var body instanceInsertBody
			if json.Unmarshal(request.Body, &body) != nil {
				t.Fatal("decode reviewed body")
			}
			mutate(&body)
			encoded, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			if ValidateInstanceTransportBody(request.Project, request.Zone, encoded) {
				t.Fatal("unsafe VM reached transport")
			}
		})
	}
	if ValidateInstanceTransportBody(request.Project, request.Zone, append(append([]byte(nil), request.Body...), []byte(`{}`)...)) ||
		ValidateInstanceTransportBody("foreign-project", request.Zone, request.Body) ||
		ValidateInstanceTransportBody(request.Project, "us-central1-b", request.Body) {
		t.Fatal("foreign or trailing VM body accepted")
	}
}
