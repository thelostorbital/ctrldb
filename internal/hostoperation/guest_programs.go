// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// These fixed guest programs run on the original VM over the pinned SSH
// transport. They read only link-local metadata, the attached identity's
// token and the exact control objects. They write nothing, never retry, and
// never return provider diagnostics or credentials.

var errControlRead = errors.New("host control-object read refused; host command was not started")
var errGuestIdentity = errors.New("guest identity unavailable")

// ControlReadTarget binds a read-only permission check to the original VM and
// control bucket. The fixed check must succeed as the attached VM identity
// before the SSH shell executes the host command. No controller credentials or
// tokens cross the SSH connection.
type ControlReadTarget struct {
	Control        hostlock.Target `json:"control"`
	InstanceID     string          `json:"instanceId"`
	Instance       string          `json:"instance"`
	Zone           string          `json:"zone"`
	ServiceAccount string          `json:"serviceAccount"`
}

var controlReadName = regexp.MustCompile(`^[a-z](?:[-a-z0-9]{0,61}[a-z0-9])?$`)
var controlReadAccount = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)

func (t ControlReadTarget) Valid() bool {
	id, err := strconv.ParseUint(t.InstanceID, 10, 64)
	local, suffix, found := strings.Cut(t.ServiceAccount, "@")
	return t.Control.Valid() && err == nil && id > 0 && strconv.FormatUint(id, 10) == t.InstanceID &&
		controlReadName.MatchString(t.Instance) && zonePattern.MatchString(t.Zone) && found &&
		controlReadAccount.MatchString(local) && suffix == t.Control.Project+".iam.gserviceaccount.com"
}

// EncodeControlReadTarget returns the canonical base64 argument. It contains
// no shell metacharacters and no credential.
func EncodeControlReadTarget(t ControlReadTarget) (string, error) {
	raw, err := json.Marshal(t)
	if err != nil || !t.Valid() {
		return "", errControlRead
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

// ParseControlReadTarget accepts only the canonical encoding produced by
// EncodeControlReadTarget: strict base64, known fields, no duplicates.
func ParseControlReadTarget(encoded string) (ControlReadTarget, error) {
	var t ControlReadTarget
	if len(encoded) == 0 || len(encoded) > 4096 {
		return ControlReadTarget{}, errControlRead
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || base64.StdEncoding.EncodeToString(raw) != encoded {
		return ControlReadTarget{}, errControlRead
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&t) != nil || decoder.More() {
		return ControlReadTarget{}, errControlRead
	}
	canonical, err := json.Marshal(t)
	if err != nil || !bytes.Equal(canonical, raw) || !t.Valid() {
		return ControlReadTarget{}, errControlRead
	}
	return t, nil
}

// CheckControlRead reads the exact control bucket and lock object as the
// attached VM identity. Success is silent and grants nothing by itself; the
// following fixed host command still requires its own signed admission.
func CheckControlRead(ctx context.Context, target ControlReadTarget) error {
	return checkControlRead(ctx, target, metadataClient(), escrowAPIClient())
}

func checkControlRead(ctx context.Context, target ControlReadTarget, metadata, api *http.Client) error {
	if ctx == nil || ctx.Err() != nil || metadata == nil || api == nil || !target.Valid() {
		return errControlRead
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	c := target.Control
	for _, expected := range [][2]string{
		{"instance/id", target.InstanceID}, {"instance/name", target.Instance},
		{"project/project-id", c.Project}, {"project/numeric-project-id", c.ProjectNumber},
		{"instance/service-accounts/default/email", target.ServiceAccount},
		{"instance/zone", "projects/" + c.ProjectNumber + "/zones/" + target.Zone},
	} {
		value, err := metadataValue(ctx, metadata, expected[0])
		if err != nil || value != expected[1] {
			return errControlRead
		}
	}
	token, err := readEscrowToken(ctx, metadata, target.ServiceAccount, c.ProjectNumber)
	if err != nil {
		return errControlRead
	}
	defer func() { token.value = "" }()
	bucketPath := "b/" + url.PathEscape(c.Bucket)
	objectPath := bucketPath + "/o/" + url.PathEscape(c.ObjectName())
	if readAutomationBucket(ctx, api, token, bucketPath, c) != nil {
		return errControlRead
	}
	object, err := readAutomationLockObject(ctx, api, token, objectPath, c)
	if err != nil || beforeSize(object) > 16384 {
		return errControlRead
	}
	// Bracket the object read with the original bucket identity so a replaced
	// bucket of the same name cannot satisfy the check.
	if readAutomationBucket(ctx, api, token, bucketPath, c) != nil || ctx.Err() != nil || !walltime.Now().Before(token.expires) {
		return errControlRead
	}
	return nil
}

// GuestIdentity is the original guest's own metadata view, read only for
// controller enrollment. It grants no enrollment or initialization authority.
type GuestIdentity struct {
	Schema         string `json:"schema"`
	Project        string `json:"project"`
	Zone           string `json:"zone"`
	InstanceID     string `json:"instanceId"`
	Instance       string `json:"instance"`
	PrivateAddress string `json:"privateAddress"`
	Hostname       string `json:"hostname"`
}

// ObserveGuestIdentity reads the six fixed metadata keys within 20 seconds.
// The controller compares every value with original provider custody.
func ObserveGuestIdentity(ctx context.Context) (GuestIdentity, error) {
	return observeGuestIdentity(ctx, metadataClient())
}

func observeGuestIdentity(ctx context.Context, metadata *http.Client) (GuestIdentity, error) {
	if ctx == nil || ctx.Err() != nil || metadata == nil {
		return GuestIdentity{}, errGuestIdentity
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	keys := []string{"project/project-id", "instance/zone", "instance/id", "instance/name", "instance/network-interfaces/0/ip", "instance/hostname"}
	values := make([]string, len(keys))
	for i, key := range keys {
		value, err := metadataValueBounded(ctx, metadata, key, 1024)
		if err != nil || !printableASCII(value) {
			return GuestIdentity{}, errGuestIdentity
		}
		values[i] = value
	}
	if ctx.Err() != nil {
		return GuestIdentity{}, errGuestIdentity
	}
	return GuestIdentity{"HostGuestIdentityV1", values[0], values[1], values[2], values[3], values[4], values[5]}, nil
}

// VerifyGuestScope checks that this guest is the reviewed project, zone and
// numeric instance before a pre-installation program reads its payload.
func VerifyGuestScope(ctx context.Context, project, zone, instanceID string) error {
	return verifyGuestScope(ctx, metadataClient(), project, zone, instanceID)
}

func verifyGuestScope(ctx context.Context, metadata *http.Client, project, zone, instanceID string) error {
	if ctx == nil || ctx.Err() != nil || metadata == nil || !projectPattern.MatchString(project) || !zonePattern.MatchString(zone) || !instancePattern.MatchString(instanceID) || !validBootNumber(instanceID) {
		return errGuestIdentity
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	values := make([]string, 3)
	for i, key := range []string{"project/project-id", "instance/id", "instance/zone"} {
		value, err := metadataValue(ctx, metadata, key)
		if err != nil {
			return errGuestIdentity
		}
		values[i] = value
	}
	number, path, found := strings.Cut(strings.TrimPrefix(values[2], "projects/"), "/zones/")
	if values[0] != project || values[1] != instanceID || !strings.HasPrefix(values[2], "projects/") || !found || path != zone || !validBootNumber(number) || ctx.Err() != nil {
		return errGuestIdentity
	}
	return nil
}

func printableASCII(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] > 0x7e {
			return false
		}
	}
	return true
}
