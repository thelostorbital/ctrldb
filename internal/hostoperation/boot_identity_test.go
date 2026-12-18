// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

func bootIdentityFixture() BootResourceIdentity {
	return BootResourceIdentity{Project: "example-project", ProjectNumber: "123456789012", Zone: "us-central1-a", InstanceName: "example-node", InstanceID: "1234567890123456789", ServiceAccount: "node-sa@example-project.iam.gserviceaccount.com", BootDisk: BootDiskIdentity{"example-boot", "1111111111111111111", "example-boot"}, DataDisk: BootDiskIdentity{"example-data", "2222222222222222222", "example-data"}}
}
func bootInstanceFixture(b BootResourceIdentity) map[string]any {
	disks := []any{}
	for i, d := range []BootDiskIdentity{b.BootDisk, b.DataDisk} {
		disks = append(disks, map[string]any{"boot": i == 0, "index": i, "interface": "SCSI", "type": "PERSISTENT", "mode": "READ_WRITE", "deviceName": d.DeviceName, "source": b.selfLink("/disks/" + d.Name)})
	}
	return map[string]any{"id": b.InstanceID, "name": b.InstanceName, "zone": b.selfLink(""), "status": "RUNNING", "disks": disks, "serviceAccounts": []any{map[string]any{"email": b.ServiceAccount, "scopes": []string{"https://www.googleapis.com/auth/cloud-platform"}}}}
}
func bootDiskFixture(b BootResourceIdentity, d BootDiskIdentity) map[string]any {
	return map[string]any{"id": d.ID, "name": d.Name, "zone": b.selfLink(""), "status": "READY", "users": []string{b.selfLink("/instances/" + b.InstanceName)}}
}
func bootClients(t *testing.T, b BootResourceIdentity, fault string, cancel context.CancelFunc, useTargetMetadata ...bool) (*http.Client, *http.Client, *int) {
	t.Helper()
	calls := 0
	metadata := metadataClient()
	metadata.Transport = escrowTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.URL.Host != "169.254.169.254" || r.Header.Get("Authorization") != "" || r.Header.Get("Metadata-Flavor") != "Google" {
			t.Fatal("unsafe metadata request")
		}
		values := fixtureMetadataValues()
		if len(useTargetMetadata) > 0 && useTargetMetadata[0] {
			values["/computeMetadata/v1/project/project-id"] = b.Project
			values["/computeMetadata/v1/project/numeric-project-id"] = b.ProjectNumber
			values["/computeMetadata/v1/instance/zone"] = "projects/" + b.ProjectNumber + "/zones/" + b.Zone
			values["/computeMetadata/v1/instance/id"] = b.InstanceID
			disks, _ := json.Marshal([]map[string]any{{"deviceName": b.BootDisk.DeviceName, "index": 0, "interface": "SCSI", "mode": "READ_WRITE", "type": "PERSISTENT"}, {"deviceName": b.DataDisk.DeviceName, "index": 1, "interface": "SCSI", "mode": "READ_WRITE", "type": "PERSISTENT"}})
			values["/computeMetadata/v1/instance/disks/"] = string(disks)
		}
		base := "/computeMetadata/v1/instance/service-accounts/" + b.ServiceAccount
		values[base+"/email"] = b.ServiceAccount
		values[base+"/scopes"] = "https://www.googleapis.com/auth/cloud-platform\n"
		values[base+"/token"] = `{"access_token":"synthetic-test-token-not-a-credential","expires_in":3600,"token_type":"Bearer"}`
		if fault == "metadata drift" && calls == 6 {
			values["/computeMetadata/v1/instance/id"] = "999"
		}
		if fault == "wrong account" {
			values[base+"/email"] = "foreign@example-project.iam.gserviceaccount.com"
		}
		value, ok := values[r.URL.Path]
		if !ok {
			t.Fatal("unexpected metadata path")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Metadata-Flavor": {"Google"}}, Body: io.NopCloser(strings.NewReader(value))}, nil
	})
	api := escrowAPIClient()
	api.Transport = escrowTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "GET" || r.URL.Scheme != "https" || r.URL.Host != "compute.googleapis.com" || r.Header.Get("Authorization") != "Bearer synthetic-test-token-not-a-credential" || r.Body != nil {
			t.Fatal("unsafe provider request")
		}
		var value map[string]any
		switch r.URL.Path {
		case "/compute/v1/" + b.zonePath() + "/instances/" + b.InstanceName:
			if r.URL.Query().Get("fields") != bootInstanceFields {
				t.Fatal("wrong instance projection")
			}
			value = bootInstanceFixture(b)
			switch fault {
			case "instance replacement":
				value["id"] = "3333333333333333333"
			case "instance drift":
				if calls == 6 {
					value["id"] = "3333333333333333333"
				}
			case "stopped":
				value["status"] = "TERMINATED"
			case "foreign zone":
				value["zone"] = b.selfLink("") + "-foreign"
			case "foreign account":
				value["serviceAccounts"] = []any{map[string]any{"email": "foreign@example-project.iam.gserviceaccount.com", "scopes": []string{"https://www.googleapis.com/auth/cloud-platform"}}}
			case "read only":
				value["disks"].([]any)[1].(map[string]any)["mode"] = "READ_ONLY"
			case "wrong source":
				value["disks"].([]any)[1].(map[string]any)["source"] = b.selfLink("/disks/foreign-data")
			case "duplicate index":
				value["disks"].([]any)[1].(map[string]any)["index"] = 0
			case "extra disk":
				value["disks"] = append(value["disks"].([]any), value["disks"].([]any)[1])
			case "unknown":
				value["unrequested"] = true
			case "reordered":
				d := value["disks"].([]any)
				value["disks"] = []any{d[1], d[0]}
			}
		case "/compute/v1/" + b.zonePath() + "/disks/" + b.BootDisk.Name:
			if r.URL.Query().Get("fields") != bootDiskFields {
				t.Fatal("wrong disk projection")
			}
			value = bootDiskFixture(b, b.BootDisk)
			if fault == "boot replacement" {
				value["id"] = "3333333333333333333"
			}
		case "/compute/v1/" + b.zonePath() + "/disks/" + b.DataDisk.Name:
			value = bootDiskFixture(b, b.DataDisk)
			switch fault {
			case "data replacement":
				value["id"] = "3333333333333333333"
			case "data drift":
				if calls == 5 {
					value["id"] = "3333333333333333333"
				}
			case "foreign user":
				value["users"] = []string{b.selfLink("/instances/foreign")}
			case "shared disk":
				value["users"] = []string{b.selfLink("/instances/" + b.InstanceName), b.selfLink("/instances/foreign")}
			case "detached":
				delete(value, "users")
			case "disk not ready":
				value["status"] = "RESTORING"
			}
		default:
			t.Fatal("unexpected provider path")
		}
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		status := 200
		header := http.Header{}
		switch fault {
		case "denied":
			status = 403
		case "redirect":
			status = 307
			header.Set("Location", "https://foreign.example.invalid")
		case "encoding":
			header.Set("Content-Encoding", "gzip")
		case "lost response":
			return nil, errors.New("synthetic secret-looking diagnostic")
		case "duplicate":
			raw = append([]byte(`{"id":"wrong",`), raw[1:]...)
		case "null":
			raw = []byte(`{"id":null}`)
		case "trailing":
			raw = append(raw, []byte(`{}`)...)
		case "oversize":
			raw = []byte(strings.Repeat("x", (32<<10)+1))
		case "canceled":
			cancel()
		}
		return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
	})
	return metadata, api, &calls
}
func TestBootResourceObservationChecksOriginalIDsAndBothEnds(t *testing.T) {
	for _, mode := range []string{"valid", "reordered"} {
		t.Run(mode, func(t *testing.T) {
			b := bootIdentityFixture()
			metadata, api, calls := bootClients(t, b, mode, func() {})
			before := time.Now().UTC()
			got, err := observeBootResources(context.Background(), b, metadata, api)
			raw, _ := json.Marshal(b)
			sum := sha256.Sum256(raw)
			if err != nil || *calls != 6 || got.Schema != "HostBootResourceObservationV1" || got.IdentitySHA256 != hex.EncodeToString(sum[:]) || got.ObservedAt.Before(before) || got.ValidUntil.Sub(got.ObservedAt) != 30*time.Second || !time.Now().UTC().Before(got.ValidUntil) {
				t.Fatal("incomplete observation", err, *calls)
			}
		})
	}
}
func TestBootResourceObservationRejectsDriftAndAmbiguity(t *testing.T) {
	for _, fault := range []string{"wrong account", "instance replacement", "instance drift", "stopped", "foreign zone", "foreign account", "read only", "wrong source", "duplicate index", "extra disk", "unknown", "boot replacement", "data replacement", "data drift", "foreign user", "shared disk", "detached", "disk not ready", "metadata drift", "denied", "redirect", "encoding", "lost response", "duplicate", "null", "trailing", "oversize", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			b := bootIdentityFixture()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			metadata, api, calls := bootClients(t, b, fault, cancel)
			got, err := observeBootResources(ctx, b, metadata, api)
			if err != errBootIdentity || got != (BootResourceObservation{}) {
				t.Fatal("unverified resource accepted", fault, err)
			}
			expected := 1
			switch fault {
			case "wrong account":
				expected = 0
			case "boot replacement":
				expected = 2
			case "data replacement", "foreign user", "shared disk", "detached", "disk not ready":
				expected = 3
			case "data drift":
				expected = 5
			case "instance drift", "metadata drift":
				expected = 6
			}
			if *calls != expected {
				t.Fatal("continued after failure or retried", *calls, expected)
			}
		})
	}
}
func TestBootResourceObservationRejectsUnboundedTargetsBeforeIO(t *testing.T) {
	changes := []func(*BootResourceIdentity){
		func(b *BootResourceIdentity) { b.Project = "../foreign" }, func(b *BootResourceIdentity) { b.ProjectNumber = "0123" }, func(b *BootResourceIdentity) { b.Zone = "us-central1-a/foreign" }, func(b *BootResourceIdentity) { b.InstanceName = "../foreign" }, func(b *BootResourceIdentity) { b.InstanceID = "18446744073709551616" }, func(b *BootResourceIdentity) { b.ServiceAccount = "node-sa@foreign-project.iam.gserviceaccount.com" }, func(b *BootResourceIdentity) { b.DataDisk.ID = b.BootDisk.ID }, func(b *BootResourceIdentity) { b.DataDisk.Name = b.BootDisk.Name }, func(b *BootResourceIdentity) { b.DataDisk.DeviceName = b.BootDisk.DeviceName }, func(b *BootResourceIdentity) { b.DataDisk.ID = "0" },
	}
	for _, change := range changes {
		b := bootIdentityFixture()
		change(&b)
		calls := 0
		c := &http.Client{Transport: escrowTransport(func(*http.Request) (*http.Response, error) { calls++; return nil, errors.New("unexpected") })}
		got, err := observeBootResources(context.Background(), b, c, c)
		if err != errBootIdentity || got != (BootResourceObservation{}) || calls != 0 {
			t.Fatal("invalid target performed I/O")
		}
	}
}
func TestBootResourceObservationNativeGate(t *testing.T) {
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" && os.Geteuid() == 0 {
		t.Skip("supported native runtime")
	}
	if got, err := ObserveBootResources(context.Background(), bootIdentityFixture()); err != errBootIdentity || got != (BootResourceObservation{}) {
		t.Fatal("unsupported native host admitted")
	}
}
