// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

const tdOperation = "op-0123456789abcdef"

// writeTeardownRecords writes the records a completed apply leaves, in the
// shapes their stages write (network, subnet and router shapes were checked
// against a connected run's kept state).
func writeTeardownRecords(t *testing.T) (control.StateDirectory, string) {
	t.Helper()
	local, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(local, 0700) != nil {
		t.Fatal("state")
	}
	directory, err := control.NewStateDirectory(local)
	if err != nil {
		t.Fatal(err)
	}
	put := func(name string, v any) {
		raw, err := json.Marshal(v)
		if err != nil || os.WriteFile(filepath.Join(local, name), raw, 0600) != nil {
			t.Fatal(name)
		}
	}
	verified := func(id string, proof any) {
		put("deployment-"+id+"-"+tdOperation+"-"+id+".verified.json", map[string]any{"Schema": "DeploymentNetworkResourceVerifiedV1", "RequestID": "r", "Proof": proof, "Ownership": map[string]any{}})
	}
	gate := "deployment-storage-admission-" + tdOperation
	put(gate+".deployment-terminal-result.json", map[string]any{"schema": "DeploymentCompletionV1", "operationId": tdOperation})
	put(gate+".application-firewall-verified.json", DeploymentApplicationFirewall{Schema: "DeploymentApplicationFirewallV1", Name: "ctrldb-staging-app", ID: "7001000000000000001", Operation: "operation-1"})
	put(gate+".dr-transfer-job-result.json", map[string]any{"Response": map[string]any{"name": "transferJobs/ctrldb-staging-dr-0a1b2c3d4e5f", "creationTime": "2026-10-07T01:00:00Z"}, "Succeeded": true})
	put(gate+".monitoring-descriptor-01-result.json", map[string]any{"Response": map[string]any{"name": "projects/example-project/metricDescriptors/custom.googleapis.com/ctrldb/host/heartbeat", "type": "custom.googleapis.com/ctrldb/host/heartbeat"}, "Succeeded": true})
	put(gate+".monitoring-policy-backup_missed-result.json", map[string]any{"Response": map[string]any{"name": "projects/example-project/alertPolicies/111"}, "Succeeded": true})
	put(gate+".monitoring-policy-mongodb_down-result.json", map[string]any{"Response": map[string]any{"name": "projects/example-project/alertPolicies/112"}, "Succeeded": true})
	put(gate+".monitoring-channel-01-result.json", map[string]any{"Response": map[string]any{"name": "projects/example-project/notificationChannels/221"}, "Succeeded": true})
	compute := func(id, name, zone, region string) map[string]any {
		v := map[string]any{"id": id, "name": name, "creationTimestamp": "2026-10-07T00:00:00Z"}
		if zone != "" {
			v["zone"] = "https://www.googleapis.com/compute/v1/projects/example-project/zones/" + zone
		}
		if region != "" {
			v["region"] = "https://www.googleapis.com/compute/v1/projects/example-project/regions/" + region
		}
		return v
	}
	vm := compute("6001", "ctrldb-staging", "asia-south1-a", "")
	vm["deletionProtection"] = true
	put("deployment-instance-"+tdOperation+"-instance.verified.json", map[string]any{"Schema": "DeploymentNetworkResourceVerifiedV1", "Proof": map[string]any{"Instance": vm}})
	for i, id := range []string{"data-disk", "boot-disk"} {
		put("deployment-disk-"+tdOperation+"-"+id+".verified.json", map[string]any{"Schema": "DeploymentDiskVerifiedV1", "Proof": map[string]any{"Disk": map[string]any{"Disk": compute("500"+string(rune('1'+i)), "ctrldb-staging-"+id, "asia-south1-a", "")}}})
	}
	for _, id := range []string{"host-metrics-binding", "host-read-binding"} {
		put("deployment-"+id+"-"+tdOperation+"-"+id+".intent.json", map[string]any{"Request": provision.ResourceCreationRequest{ResourceID: id, Body: json.RawMessage(`{"role":"projects/example-project/roles/` + id + `","members":["serviceAccount:ctrldb-host@example-project.iam.gserviceaccount.com"],"condition":{"title":"","description":"","expression":""}}`)}})
		verified(id, map[string]any{"Result": map[string]any{}})
	}
	for _, id := range []string{"host-metrics-role", "escrow-writer", "host-read-role"} {
		verified(id, map[string]any{"Result": IAMRoleObservation{Name: "projects/example-project/roles/" + id, Etag: "BwX0"}})
	}
	for _, id := range []string{"backup-deny", "dr-backup-deny"} {
		verified(id, map[string]any{"Result": BackupDenyObservation{Name: "policies/x/denypolicies/" + id, UID: "uid-" + id, CreatedAt: time.Date(2026, 10, 7, 0, 0, 0, 0, time.UTC)}})
	}
	for _, id := range []string{"backup-tag-binding", "dr-backup-tag-binding"} {
		verified(id, map[string]any{"Result": BackupTagObservation{BindingName: "tagBindings/%2F%2Fstorage.googleapis.com%2Fprojects%2F_%2Fbuckets%2F" + id + "/tagValues/2", ValueID: "tagValues/2", Location: "asia-south1"}})
	}
	for i, id := range []string{"backup", "dr-backup"} {
		verified(id, map[string]any{"Result": map[string]any{"Bucket": control.BucketDescriptor{Identity: control.BucketIdentity{Name: "example-project-ctrldb-" + id, Project: "example-project", Location: "asia-south1"}, Generation: int64(1700000000000001 + i), TimeCreated: time.Date(2026, 10, 7, 0, 0, 0, 0, time.UTC)}}})
	}
	for _, id := range []string{"backup-tag-home", "backup-tag-dr", "backup-tag-key"} {
		name := "tagValues/" + id
		if id == "backup-tag-key" {
			name = "tagKeys/1"
		}
		verified(id, map[string]any{"Result": map[string]any{"Name": name}})
	}
	for _, id := range []string{"escrow-root", "escrow-pbm", "escrow-keyfile", "escrow-cakey", "access-ca", "access-application"} {
		verified(id, map[string]any{"Result": map[string]any{"Sink": EscrowSinkIdentity{Key: id, Name: "projects/example-project/secrets/ctrldb-staging-" + id, CreatedAt: time.Date(2026, 10, 7, 0, 30, 0, 0, time.UTC)}}})
		// Bindings and their verified records must never become inventory.
		verified(id+"-binding", map[string]any{"Result": map[string]any{}})
	}
	for i, id := range []string{"host-identity", "transfer-identity"} {
		// The verified proof wraps the account readback with its keys and policy.
		verified(id, map[string]any{"Identity": map[string]any{"Identity": map[string]any{"email": id + "@example-project.iam.gserviceaccount.com", "uniqueId": "10400000000000000000" + string(rune('1'+i))}, "Keys": []any{}, "Policy": map[string]any{}}})
	}
	verified("admin-firewall", map[string]any{"Readback": map[string]any{"Firewall": compute("4001", "ctrldb-staging-iap", "", ""), "Dependencies": map[string]any{}}})
	verified("address", map[string]any{"Readback": map[string]any{"Address": compute("4002", "ctrldb-staging-ip", "", "asia-south1"), "Dependencies": map[string]any{}}})
	verified("router", map[string]any{"Readback": map[string]any{"Router": compute("4003", "ctrldb-staging-router", "", "asia-south1"), "NATIPs": []any{}}})
	for i, id := range []string{"restore-subnet", "subnet"} {
		subnetID := "300" + string(rune('2'-i))
		put("deployment-subnet-"+tdOperation+"-"+id+".verified.json", map[string]any{"Schema": "DeploymentNetworkVerifiedV1", "Proof": map[string]any{"subnetId": subnetID, "subnet": compute(subnetID, "ctrldb-"+id, "", "asia-south1")}})
	}
	put("deployment-network-"+tdOperation+"-network.verified.json", map[string]any{"Schema": "DeploymentNetworkVerifiedV1", "Proof": map[string]any{"networkId": "2001", "network": compute("2001", "ctrldb-staging", "", "")}})
	return directory, local
}

func TestTeardownInventoryReadsEveryRecordedResourceInDependencyOrder(t *testing.T) {
	directory, _ := writeTeardownRecords(t)
	got, retained, err := readTeardownInventory(directory, tdOperation)
	if err != nil {
		t.Fatal(err)
	}
	if len(retained) != 9 || !strings.HasPrefix(retained[0].Name, "deny-policy ") || !strings.Contains(retained[0].Reason, "deletion guard") {
		t.Fatal("protected backup storage not retained", retained)
	}
	var steps []string
	for _, r := range got {
		steps = append(steps, r.Kind+":"+r.Step)
	}
	want := "compute-firewall-application:application-firewall,transfer-job:dr-transfer-job,alert-policy:monitoring-policy-backup_missed,alert-policy:monitoring-policy-mongodb_down,alert-channel:monitoring-channel-01,metric-descriptor:monitoring-descriptor-01,compute-instance-protection:instance-protection,compute-instance:instance,compute-disk:data-disk,compute-disk:boot-disk,project-binding:host-metrics-binding,project-binding:host-read-binding,iam-role:host-metrics-role,iam-role:escrow-writer,iam-role:host-read-role,secret:access-application,secret:access-ca,secret:escrow-cakey,secret:escrow-keyfile,secret:escrow-pbm,secret:escrow-root,service-account:host-identity,service-account:transfer-identity,compute-firewall-admin:admin-firewall,compute-address:address,compute-router:router,compute-subnetwork:restore-subnet,compute-subnetwork:subnet,compute-network:network"
	if strings.Join(steps, ",") != want {
		t.Fatal(strings.Join(steps, ","))
	}
	located := map[string]string{"instance": "asia-south1-a", "data-disk": "asia-south1-a", "router": "asia-south1", "subnet": "asia-south1", "network": ""}
	for _, r := range got {
		if want, ok := located[r.Step]; ok && r.Location != want {
			t.Fatal(r.Step, r.Location)
		}
	}
	// The inventory is a valid reviewed resource list in dependency order.
	review := provision.TeardownReview{Resources: got}
	raw, _ := json.Marshal(review.Resources)
	if !json.Valid(raw) {
		t.Fatal("inventory")
	}
}

func TestTeardownInventoryRefusesIncompleteOrUnsuccessfulRecords(t *testing.T) {
	gate := "deployment-storage-admission-" + tdOperation
	for name, mutate := range map[string]func(string){
		"no completion": func(local string) { _ = os.Remove(filepath.Join(local, gate+".deployment-terminal-result.json")) },
		"unknown protection": func(local string) {
			replaceJSON(t, filepath.Join(local, "deployment-instance-"+tdOperation+"-instance.verified.json"), `"deletionProtection":true`, `"deletionProtection":null`)
		},
		"no network": func(local string) {
			_ = os.Remove(filepath.Join(local, "deployment-network-"+tdOperation+"-network.verified.json"))
		},
		"failed job": func(local string) {
			_ = os.WriteFile(filepath.Join(local, gate+".dr-transfer-job-result.json"), []byte(`{"Response":{"name":"transferJobs/x"},"Succeeded":false}`), 0600)
		},
		"failed policy": func(local string) {
			_ = os.WriteFile(filepath.Join(local, gate+".monitoring-policy-mongodb_down-result.json"), []byte(`{"Response":{},"Succeeded":true}`), 0600)
		},
		"no ca secret": func(local string) {
			_ = os.Remove(filepath.Join(local, "deployment-access-ca-"+tdOperation+"-access-ca.verified.json"))
		},
		"replaced subnet": func(local string) {
			replaceJSON(t, filepath.Join(local, "deployment-subnet-"+tdOperation+"-subnet.verified.json"), `"subnetId":"3001"`, `"subnetId":"3999"`)
		},
		// An account outside the verified readback is not the recorded identity.
		"unwrapped identity": func(local string) {
			raw, _ := json.Marshal(map[string]any{"Schema": "DeploymentIdentityVerifiedV1", "Proof": map[string]any{"Identity": map[string]any{"email": "host-identity@example-project.iam.gserviceaccount.com", "uniqueId": "104000000000000000001"}}})
			_ = os.WriteFile(filepath.Join(local, "deployment-host-identity-"+tdOperation+"-host-identity.verified.json"), raw, 0600)
		},
		"wide record": func(local string) {
			_ = os.Chmod(filepath.Join(local, "deployment-router-"+tdOperation+"-router.verified.json"), 0644)
		},
	} {
		t.Run(name, func(t *testing.T) {
			directory, local := writeTeardownRecords(t)
			mutate(local)
			if _, _, err := readTeardownInventory(directory, tdOperation); err == nil {
				t.Fatal("incomplete inventory accepted")
			}
		})
	}
}

func replaceJSON(t *testing.T, path, old, new string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(raw), old) {
		t.Fatal("fixture", path, string(raw))
	}
	if os.WriteFile(path, []byte(strings.Replace(string(raw), old, new, 1)), 0600) != nil {
		t.Fatal("write")
	}
}
