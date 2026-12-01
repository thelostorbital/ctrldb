// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
)

// The nonce is a public review binding, never a credential or proof of root.
// Deterministic derivation lets Parse reconstruct the exact reviewed payload.
func bootAnnouncementNonce(c config.ProvisioningConfiguration, account, inventory string, created time.Time) (string, error) {
	if c.Revision() == "" || account == "" || inventory == "" || created.IsZero() {
		return "", rejected("bootstrap announcement scope")
	}
	binding, err := json.Marshal([]string{"CtrlDBBootstrapAnnouncementV1", c.Revision(), account, inventory, created.UTC().Format(time.RFC3339Nano)})
	if err != nil {
		return "", rejected("bootstrap announcement binding")
	}
	digest := sha256.Sum256(binding)
	return hex.EncodeToString(digest[:]), nil
}

// BootstrapObjectName is the control-bucket object that holds the reviewed
// ctrldb-bootstrap executable the VM fetches for its first-boot announcement.
func BootstrapObjectName(bootstrapSHA256 string) string { return "bootstrap/" + bootstrapSHA256 }

// bootAnnouncementTemplate is the whole first-boot startup script. Every %s is
// a reviewed value whose pattern admits no quote, space or shell character.
// The VM fetches its own access token from the metadata server, retries the
// download until the host read grant exists (at most 180 attempts), runs the
// executable only if its SHA-256 matches the plan, and never passes the token
// on a command line.
const bootAnnouncementTemplate = `#!/bin/sh
# CtrlDB first-boot host-key announcement (reviewed; no other input).
set -eu
umask 077
url='https://storage.googleapis.com/storage/v1/b/%[1]s/o/bootstrap%%2F%[2]s?alt=media'
meta='http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token'
file=/run/ctrldb-bootstrap-announce
attempt=0
while :; do
  token=$(/usr/bin/curl -fsS --max-time 10 -H 'Metadata-Flavor: Google' "$meta" | /usr/bin/sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p') || token=
  if [ -n "$token" ] && printf 'Authorization: Bearer %%s\n' "$token" | /usr/bin/curl -fsS --proto =https --max-time 300 -H @- -o "$file" "$url"; then
    break
  fi
  attempt=$((attempt + 1))
  [ "$attempt" -lt 180 ] || exit 1
  sleep 10
done
token=
echo '%[2]s  /run/ctrldb-bootstrap-announce' | /usr/bin/sha256sum -c --quiet -
/usr/bin/chmod 0500 "$file"
exec "$file" announce --project '%[3]s' --zone '%[4]s' --name '%[5]s' --nonce '%[6]s'
`

var (
	announcementBucket = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$`)
	announcementSHA    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	announcementName   = regexp.MustCompile(`^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	announcementShape  = func() *regexp.Regexp {
		pattern := regexp.QuoteMeta(strings.NewReplacer("%[1]s", "\x00b", "%[2]s", "\x00s", "%[3]s", "\x00p", "%[4]s", "\x00z", "%[5]s", "\x00n", "%[6]s", "\x00o", "%%", "%").Replace(bootAnnouncementTemplate))
		groups := map[string]string{"b": `(?P<bucket>[a-z0-9][a-z0-9._-]{1,61}[a-z0-9])`, "s": `(?P<sha>[0-9a-f]{64})`, "p": `(?P<project>[a-z][a-z0-9-]{4,28}[a-z0-9])`,
			"z": `(?P<zone>[a-z]+(?:-[a-z0-9]+)+[0-9]-[a-z])`, "n": `(?P<name>[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?)`, "o": `(?P<nonce>[0-9a-f]{64})`}
		seen := map[string]bool{}
		for _, key := range []string{"b", "s", "p", "z", "n", "o"} {
			for strings.Contains(pattern, "\x00"+key) {
				replacement := groups[key]
				if seen[key] {
					replacement = `(?:[0-9a-f]{64})` // the repeated SHA must equal the first; checked after the match
				}
				pattern = strings.Replace(pattern, "\x00"+key, replacement, 1)
				seen[key] = true
			}
		}
		return regexp.MustCompile("^" + pattern + "$")
	}()
)

// bootAnnouncement renders the reviewed first-boot script for this VM.
func bootAnnouncement(c config.ProvisioningConfiguration, account, inventory string, created time.Time, bootstrapSHA256 string) (string, error) {
	nonce, err := bootAnnouncementNonce(c, account, inventory, created)
	if err != nil {
		return "", err
	}
	if !announcementBucket.MatchString(c.ControlBucket()) || !announcementSHA.MatchString(bootstrapSHA256) || !announcementName.MatchString(c.Instance()) {
		return "", rejected("bootstrap announcement inputs")
	}
	return renderBootAnnouncement(c.ControlBucket(), bootstrapSHA256, c.Project(), c.Zone(), c.Instance(), nonce), nil
}

func renderBootAnnouncement(bucket, bootstrapSHA256, project, zone, name, nonce string) string {
	return fmt.Sprintf(bootAnnouncementTemplate, bucket, bootstrapSHA256, project, zone, name, nonce)
}

// BootAnnouncementScope is what an exact first-boot script binds.
type BootAnnouncementScope struct {
	Bucket, BootstrapSHA256, Project, Zone, Name, Nonce string
}

// ParseBootAnnouncement accepts only an exact rendering of the reviewed
// template and returns its values.
func ParseBootAnnouncement(script string) (BootAnnouncementScope, bool) {
	match := announcementShape.FindStringSubmatch(script)
	if match == nil {
		return BootAnnouncementScope{}, false
	}
	get := func(name string) string { return match[announcementShape.SubexpIndex(name)] }
	scope := BootAnnouncementScope{get("bucket"), get("sha"), get("project"), get("zone"), get("name"), get("nonce")}
	if renderBootAnnouncement(scope.Bucket, scope.BootstrapSHA256, scope.Project, scope.Zone, scope.Name, scope.Nonce) != script {
		return BootAnnouncementScope{}, false
	}
	return scope, true
}
