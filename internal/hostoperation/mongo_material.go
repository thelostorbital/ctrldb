// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
)

func (c *Claim) mongoMaterialFiles(layout hostlayout.Layout, address netip.Addr, m MongoMaterials, now time.Time) (map[string][]byte, string, error) {
	if !address.Is4() || !address.IsPrivate() || len(m.CA) == 0 || len(m.CA) > 16<<10 {
		return nil, "", errMongoInputs
	}
	files := map[string][]byte{"tls/mongod/ca.pem": append([]byte(nil), m.CA...), "tls/mongod/mongod.pem": m.ServerPEM.CopyBytes(), "secrets/mongod-keyfile": m.ReplicaKey.CopyBytes()}
	good := false
	defer func() {
		if !good {
			for _, data := range files {
				clear(data)
			}
		}
	}()
	sum := sha256.Sum256(files["tls/mongod/ca.pem"])
	if hex.EncodeToString(sum[:]) != c.record.Request.CASHA256 || !validMongoReplicaKey(files["secrets/mongod-keyfile"]) {
		return nil, "", errMongoInputs
	}
	fingerprint, _, err := checkMongoCertificate(files["tls/mongod/ca.pem"], files["tls/mongod/mongod.pem"], c.record.Request.MemberDNS, address, now, c.record.Request.ExpiresAt)
	if err != nil {
		return nil, "", errMongoInputs
	}
	stack, err := host.RenderStack(address, c.record.Request.ReplicaSet, layout)
	if err != nil {
		return nil, "", errMongoInputs
	}
	files["config/mongod.json"] = stack.MongodJSON()
	good = true
	return files, fingerprint, nil
}
func validMongoReplicaKey(data []byte) bool {
	if len(data) != 128 {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(string(data))
	defer clear(decoded)
	return err == nil && len(decoded) == 96 && base64.StdEncoding.EncodeToString(decoded) == string(data)
}
