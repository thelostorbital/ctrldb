// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hosttransport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// GuestIdentity is the original guest's own metadata view; see hostoperation.
type GuestIdentity = hostoperation.GuestIdentity

// ObserveGuestIdentity owns conn and reads metadata over freshly pinned SSH.
// Expected values must come from original provider custody. This read grants
// no enrollment or initialization authority. The hostname is obtained from the
// guest because either zonal or global internal DNS can be configured by GCP.
func ObserveGuestIdentity(ctx context.Context, conn net.Conn, r BootstrapRequest, instance, address string) (GuestIdentity, error) {
	fail := func() (GuestIdentity, error) {
		return GuestIdentity{}, errors.New("original guest identity unavailable")
	}
	if conn == nil {
		return fail()
	}
	defer func() { _ = conn.Close() }()
	ip, ipErr := netip.ParseAddr(address)
	if ctx == nil || ctx.Err() != nil || !validBootstrapSSH(r.SSH, time.Now().UTC()) || !bootstrapProject.MatchString(r.Project) || !bootstrapZone.MatchString(r.Zone) || !positiveVolumeNumber(r.InstanceID) || !volumeDevice.MatchString(instance) || ipErr != nil || !ip.Is4() || !ip.IsPrivate() || ip.String() != address {
		return fail()
	}
	ctx, cancel := context.WithDeadline(ctx, r.SSH.ExpiresAt)
	defer cancel()
	ctx, stop := context.WithTimeout(ctx, 25*time.Second)
	defer stop()
	access := r.SSH
	// The installed agent is pinned by the release digest in its path; the
	// shared key-pin field carries the exact command digest.
	command := "/usr/bin/sudo -n -- " + installedAgent(access) + " guest-identity"
	access.SessionKeySHA256 = bootstrapDigest([]byte(command))
	session, err := openCommand(ctx, conn, access, command)
	if err != nil {
		return fail()
	}
	defer func() { _ = session.Close() }()
	if session.input.Close() != nil {
		return fail()
	}
	raw, err := io.ReadAll(io.LimitReader(session, 4097))
	if err != nil || len(raw) > 4096 || session.Wait() != nil || ctx.Err() != nil {
		return fail()
	}
	var got GuestIdentity
	if json.Unmarshal(raw, &got) != nil {
		return fail()
	}
	canonical, err := json.Marshal(got)
	zoneParts := strings.Split(got.Zone, "/")
	if err != nil || !bytes.Equal(raw, append(canonical, '\n')) || got.Schema != "HostGuestIdentityV1" || got.Project != r.Project || got.InstanceID != r.InstanceID || got.Instance != instance || got.PrivateAddress != address || len(zoneParts) != 4 || zoneParts[0] != "projects" || !positiveVolumeNumber(zoneParts[1]) || zoneParts[2] != "zones" || zoneParts[3] != r.Zone {
		return fail()
	}
	global := instance + ".c." + r.Project + ".internal"
	zonal := instance + "." + r.Zone + ".c." + r.Project + ".internal"
	if got.Hostname != global && got.Hostname != zonal {
		return fail()
	}
	return got, nil
}
