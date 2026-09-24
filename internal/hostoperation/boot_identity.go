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
	"net/url"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

var errBootIdentity = errors.New("original boot resources unavailable, changed or unverified")

// BootResourceIdentity must come from independently approved original creation
// evidence, never from the same lookup being verified. It is an observation
// target, not permission to boot, mount, format, mutate or clean up a resource.
// Phase one supports exactly two writable SCSI disks in the VM's own zone.
type BootResourceIdentity struct {
	Project        string           `json:"project"`
	ProjectNumber  string           `json:"projectNumber"`
	Zone           string           `json:"zone"`
	InstanceName   string           `json:"instanceName"`
	InstanceID     string           `json:"instanceId"`
	ServiceAccount string           `json:"serviceAccount"`
	BootDisk       BootDiskIdentity `json:"bootDisk"`
	DataDisk       BootDiskIdentity `json:"dataDisk"`
}
type BootDiskIdentity struct {
	Name       string `json:"name"`
	ID         string `json:"id"`
	DeviceName string `json:"deviceName"`
}
type BootResourceObservation struct {
	Schema         string    `json:"schema"`
	IdentitySHA256 string    `json:"identitySHA256"`
	ObservedAt     time.Time `json:"observedAt"`
	ValidUntil     time.Time `json:"validUntil"`
}

func validBootNumber(value string) bool {
	n, err := strconv.ParseUint(value, 10, 64)
	return err == nil && n > 0 && strconv.FormatUint(n, 10) == value
}
func (b BootResourceIdentity) valid() bool {
	if !projectPattern.MatchString(b.Project) || !validBootNumber(b.ProjectNumber) || !zonePattern.MatchString(b.Zone) || !devicePattern.MatchString(b.InstanceName) || !validBootNumber(b.InstanceID) {
		return false
	}
	suffix := "@" + b.Project + ".iam.gserviceaccount.com"
	account := strings.TrimSuffix(b.ServiceAccount, suffix)
	if account == b.ServiceAccount || len(account) < 6 || len(account) > 30 || !devicePattern.MatchString(account) {
		return false
	}
	for _, d := range []BootDiskIdentity{b.BootDisk, b.DataDisk} {
		if !devicePattern.MatchString(d.Name) || !validBootNumber(d.ID) || !devicePattern.MatchString(d.DeviceName) {
			return false
		}
	}
	return b.BootDisk.Name != b.DataDisk.Name && b.BootDisk.ID != b.DataDisk.ID && b.BootDisk.DeviceName != b.DataDisk.DeviceName
}
func (b BootResourceIdentity) zonePath() string { return "projects/" + b.Project + "/zones/" + b.Zone }
func (b BootResourceIdentity) selfLink(resource string) string {
	return "https://www.googleapis.com/compute/v1/" + b.zonePath() + resource
}
func (b BootResourceIdentity) request() Request {
	return Request{Project: b.Project, Zone: b.Zone, InstanceID: b.InstanceID, BootDevice: b.BootDisk.DeviceName, DataDevice: b.DataDisk.DeviceName}
}

// ObserveBootResources performs only bounded GETs using the exact attached VM
// account. No gcloud credentials, caller-selected endpoints, proxies, redirects,
// retries or persisted tokens are involved. Fresh permission to read the exact
// instance and both disks is required. This is NOT startup authorization or
// proof of the mounted filesystem, software, backup protection or quiescence.
func ObserveBootResources(ctx context.Context, expected BootResourceIdentity) (BootResourceObservation, error) {
	if ctx == nil || ctx.Err() != nil || !expected.valid() || runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 {
		return BootResourceObservation{}, errBootIdentity
	}
	metadata, api := metadataClient(), escrowAPIClient()
	defer metadata.CloseIdleConnections()
	defer api.CloseIdleConnections()
	return observeBootResources(ctx, expected, metadata, api)
}
func observeBootResources(ctx context.Context, expected BootResourceIdentity, metadata, api *http.Client) (BootResourceObservation, error) {
	if ctx == nil || ctx.Err() != nil || !expected.valid() || metadata == nil || api == nil {
		return BootResourceObservation{}, errBootIdentity
	}
	start := time.Now().UTC()
	until := start.Add(30 * time.Second)
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	if verifyHostIdentity(ctx, metadata, expected.request()) != nil {
		return BootResourceObservation{}, errBootIdentity
	}
	// Reuse the fixed metadata credential reader already used for host escrow.
	// Tokens stay inside this call and never appear in receipts or errors.
	token, err := readEscrowToken(ctx, metadata, expected.ServiceAccount, expected.ProjectNumber)
	if err != nil {
		return BootResourceObservation{}, errBootIdentity
	}
	defer func() { token.value = "" }()
	if readBootInstance(ctx, api, token, expected) != nil {
		return BootResourceObservation{}, errBootIdentity
	}
	for range 2 {
		for _, disk := range []BootDiskIdentity{expected.BootDisk, expected.DataDisk} {
			if readBootDisk(ctx, api, token, expected, disk) != nil {
				return BootResourceObservation{}, errBootIdentity
			}
		}
	}
	if readBootInstance(ctx, api, token, expected) != nil || verifyHostIdentity(ctx, metadata, expected.request()) != nil {
		return BootResourceObservation{}, errBootIdentity
	}
	number, err := metadataValue(ctx, metadata, "project/numeric-project-id")
	now := time.Now().UTC()
	if err != nil || number != expected.ProjectNumber || ctx.Err() != nil || now.Before(start) || !now.Before(until) || !now.Before(token.expires) {
		return BootResourceObservation{}, errBootIdentity
	}
	raw, err := json.Marshal(expected)
	if err != nil {
		return BootResourceObservation{}, errBootIdentity
	}
	sum := sha256.Sum256(raw)
	return BootResourceObservation{"HostBootResourceObservationV1", hex.EncodeToString(sum[:]), start, until}, nil
}

const bootInstanceFields = "id,name,zone,status,disks(boot,index,interface,type,mode,deviceName,source),serviceAccounts(email,scopes)"
const bootDiskFields = "id,name,zone,status,users"

func bootResourceGET(ctx context.Context, client *http.Client, token escrowToken, path, fields string, target any, keys string) error {
	if ctx.Err() != nil || !time.Now().UTC().Add(30*time.Second).Before(token.expires) {
		return errBootIdentity
	}
	endpoint := "https://compute.googleapis.com/compute/v1/" + path + "?" + url.Values{"fields": []string{fields}}.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return errBootIdentity
	}
	request.Header.Set("Authorization", "Bearer "+token.value)
	response, err := client.Do(request)
	if err != nil {
		return errBootIdentity
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Encoding") != "" {
		return errBootIdentity
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, (32<<10)+1))
	if err != nil || len(raw) > 32<<10 || response.Body.Close() != nil || ctx.Err() != nil || !escrowDecode(raw, target, keys) {
		return errBootIdentity
	}
	return nil
}
func readBootInstance(ctx context.Context, client *http.Client, token escrowToken, expected BootResourceIdentity) error {
	var wire struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		Zone   string `json:"zone"`
		Status string `json:"status"`
		Disks  []struct {
			Boot       bool   `json:"boot"`
			Index      int    `json:"index"`
			Interface  string `json:"interface"`
			Type       string `json:"type"`
			Mode       string `json:"mode"`
			DeviceName string `json:"deviceName"`
			Source     string `json:"source"`
		} `json:"disks"`
		Accounts []struct {
			Email  string   `json:"email"`
			Scopes []string `json:"scopes"`
		} `json:"serviceAccounts"`
	}
	if bootResourceGET(ctx, client, token, expected.zonePath()+"/instances/"+expected.InstanceName, bootInstanceFields, &wire, "id name zone status disks boot index interface type mode deviceName source serviceAccounts email scopes") != nil {
		return errBootIdentity
	}
	if wire.ID != expected.InstanceID || wire.Name != expected.InstanceName || wire.Zone != expected.selfLink("") || wire.Status != "RUNNING" || len(wire.Disks) != 2 || len(wire.Accounts) != 1 || wire.Accounts[0].Email != expected.ServiceAccount || !slices.Equal(wire.Accounts[0].Scopes, []string{"https://www.googleapis.com/auth/cloud-platform"}) {
		return errBootIdentity
	}
	seen := [2]bool{}
	for _, d := range wire.Disks {
		if d.Index < 0 || d.Index > 1 || seen[d.Index] || d.Boot != (d.Index == 0) || d.Interface != "SCSI" || d.Type != "PERSISTENT" || d.Mode != "READ_WRITE" {
			return errBootIdentity
		}
		want := []BootDiskIdentity{expected.BootDisk, expected.DataDisk}[d.Index]
		if d.DeviceName != want.DeviceName || d.Source != expected.selfLink("/disks/"+want.Name) {
			return errBootIdentity
		}
		seen[d.Index] = true
	}
	return nil
}
func readBootDisk(ctx context.Context, client *http.Client, token escrowToken, expected BootResourceIdentity, disk BootDiskIdentity) error {
	var wire struct {
		ID     string   `json:"id"`
		Name   string   `json:"name"`
		Zone   string   `json:"zone"`
		Status string   `json:"status"`
		Users  []string `json:"users"`
	}
	if bootResourceGET(ctx, client, token, expected.zonePath()+"/disks/"+disk.Name, bootDiskFields, &wire, "id name zone status users") != nil {
		return errBootIdentity
	}
	if wire.ID != disk.ID || wire.Name != disk.Name || wire.Zone != expected.selfLink("") || wire.Status != "READY" || !slices.Equal(wire.Users, []string{expected.selfLink("/instances/" + expected.InstanceName)}) {
		return errBootIdentity
	}
	return nil
}
