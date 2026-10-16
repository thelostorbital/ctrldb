// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
)

func invalidAttachments() map[string]string {
	good := fixtureMetadataValues()["/computeMetadata/v1/instance/disks/"]
	return map[string]string{
		"empty": "", "null": "null", "empty array": "[]",
		"missing interface":       strings.Replace(good, `"interface":"SCSI",`, "", 1),
		"unsupported interface":   strings.Replace(good, `"interface":"SCSI"`, `"interface":"NVME"`, 1),
		"null interface":          strings.Replace(good, `"interface":"SCSI"`, `"interface":null`, 1),
		"duplicate interface":     strings.Replace(good, `"interface":"SCSI"`, `"interface":"SCSI","interface":"SCSI"`, 1),
		"wrong boot":              strings.Replace(good, "example-boot", "foreign-boot", 1),
		"wrong data":              strings.Replace(good, "example-data", "foreign-data", 1),
		"same devices":            strings.Replace(good, "example-data", "example-boot", 1),
		"readonly":                strings.ReplaceAll(good, "READ_WRITE", "READ_ONLY"),
		"local scratch":           strings.ReplaceAll(good, "PERSISTENT", "SCRATCH"),
		"unknown persistent type": strings.ReplaceAll(good, "PERSISTENT", "PERSISTENT-UNKNOWN"),
		"balanced type suffix":    strings.ReplaceAll(good, "PERSISTENT", "PERSISTENT-BALANCED-UNKNOWN"),
		"balanced readonly":       strings.ReplaceAll(strings.ReplaceAll(good, "PERSISTENT", "PERSISTENT-BALANCED"), "READ_WRITE", "READ_ONLY"),
		"missing disk":            strings.Split(good, ",{")[0] + "]",
		"extra disk":              strings.TrimSuffix(good, "]") + `,{"deviceName":"foreign","index":2,"mode":"READ_WRITE","type":"PERSISTENT"}]`,
		"duplicate index":         strings.Replace(good, `"index":1`, `"index":0`, 1),
		"unknown index":           strings.Replace(good, `"index":1`, `"index":2`, 1),
		"fraction index":          strings.Replace(good, `"index":1`, `"index":1.0`, 1),
		"string index":            strings.Replace(good, `"index":1`, `"index":"1"`, 1),
		"null index":              strings.Replace(good, `"index":0`, `"index":null`, 1),
		"missing index":           strings.Replace(good, `"index":0,`, "", 1),
		"duplicate key":           strings.Replace(good, `"index":0`, `"index":0,"index":0`, 1),
		"case alias":              strings.Replace(good, `"deviceName"`, `"DeviceName"`, 1),
		"unknown key":             strings.Replace(good, `"type":"PERSISTENT"`, `"type":"PERSISTENT","foreign":true`, 1),
		"trailing value":          good + "null", "truncated": good[:len(good)-1],
		"oversize": good + strings.Repeat(" ", 4097),
	}
}
func TestAttachmentMetadataParsing(t *testing.T) {
	request := Request{BootDevice: "example-boot", DataDevice: "example-data"}
	good := fixtureMetadataValues()["/computeMetadata/v1/instance/disks/"]
	for _, data := range []string{good, " " + good + "\n", strings.ReplaceAll(good, "PERSISTENT", "PERSISTENT-BALANCED"), strings.Replace(good, "PERSISTENT", "PERSISTENT-BALANCED", 1), `[{"type":"PERSISTENT","mode":"READ_WRITE","index":1,"interface":"SCSI","deviceName":"example-data"},{"deviceName":"example-boot","index":0,"interface":"SCSI","mode":"READ_WRITE","type":"PERSISTENT"}]`} {
		if !matchesAttachments(data, request) {
			t.Fatal("valid attachment metadata rejected")
		}
	}
	for name, data := range invalidAttachments() {
		t.Run(name, func(t *testing.T) {
			if matchesAttachments(data, request) {
				t.Fatal("unsafe attachment metadata admitted")
			}
		})
	}
}
func TestAttachmentMismatchCannotCreateHostClaim(t *testing.T) {
	root, request, key, now := fixture(t)
	faults := invalidAttachments()
	names := make([]string, 0, len(faults))
	for name := range faults {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			calls := 0
			values := fixtureMetadataValues()
			values["/computeMetadata/v1/instance/disks/"] = faults[name]
			client := wireMetadataClient(t, func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.Method != http.MethodGet || r.Header.Get("Metadata-Flavor") != "Google" || r.Header.Get("Authorization") != "" {
					t.Error("unexpected metadata request")
				}
				value, ok := values[r.URL.Path]
				if !ok {
					t.Error("unexpected metadata key")
					w.WriteHeader(404)
					return
				}
				if r.URL.Path == "/computeMetadata/v1/instance/disks/" && r.URL.RawQuery != "recursive=true" {
					t.Error("attachment query is not recursive")
				}
				w.Header().Set("Metadata-Flavor", "Google")
				if _, err := io.WriteString(w, value); err != nil {
					t.Error(err)
				}
			})
			claim, err := acquireOnHost(context.Background(), root, request, key, now, client)
			if err == nil || claim != nil {
				t.Fatal("unverified attachment acquired host claim")
			}
			if calls != 5 {
				t.Fatalf("expected one attachment observation, got %d total requests", calls)
			}
			if _, err := root.Lstat(claimName); !os.IsNotExist(err) {
				t.Fatal("attachment rejection wrote host claim")
			}
		})
	}
}
