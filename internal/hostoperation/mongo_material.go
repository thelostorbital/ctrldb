// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"net"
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
	caBlock, rest := pem.Decode(files["tls/mongod/ca.pem"])
	if caBlock == nil || caBlock.Type != "CERTIFICATE" || len(caBlock.Headers) != 0 || len(rest) != 0 || !bytes.Equal(pem.EncodeToMemory(caBlock), files["tls/mongod/ca.pem"]) {
		return nil, "", errMongoInputs
	}
	ca, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil || !ca.IsCA || !ca.BasicConstraintsValid || ca.KeyUsage&x509.KeyUsageCertSign == 0 || ca.CheckSignatureFrom(ca) != nil || now.Before(ca.NotBefore) || !now.Before(ca.NotAfter) {
		return nil, "", errMongoInputs
	}
	material := files["tls/mongod/mongod.pem"]
	if len(material) == 0 || len(material) > 32<<10 {
		return nil, "", errMongoInputs
	}
	certBlock, rest := pem.Decode(material)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" || len(certBlock.Headers) != 0 {
		return nil, "", errMongoInputs
	}
	keyBlock, trailing := pem.Decode(rest)
	if keyBlock == nil || keyBlock.Type != "RSA PRIVATE KEY" || len(keyBlock.Headers) != 0 || len(trailing) != 0 || !bytes.Equal(append(pem.EncodeToMemory(certBlock), pem.EncodeToMemory(keyBlock)...), material) {
		return nil, "", errMongoInputs
	}
	pair, err := tls.X509KeyPair(material, material)
	if err != nil || len(pair.Certificate) != 1 {
		return nil, "", errMongoInputs
	}
	key, ok := pair.PrivateKey.(*rsa.PrivateKey)
	if !ok || key.N.BitLen() != 3072 || key.Validate() != nil {
		return nil, "", errMongoInputs
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || cert.IsCA || !cert.BasicConstraintsValid || !cert.NotAfter.After(c.record.Request.ExpiresAt) || cert.NotAfter.Sub(now) > 90*24*time.Hour || cert.KeyUsage != x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment || len(cert.DNSNames) != 1 || cert.DNSNames[0] != c.record.Request.MemberDNS || len(cert.IPAddresses) != 2 || len(cert.IPAddresses[0]) != net.IPv4len || len(cert.IPAddresses[1]) != net.IPv4len || !cert.IPAddresses[0].Equal(net.IP(address.AsSlice())) || !cert.IPAddresses[1].Equal(net.IPv4(127, 0, 0, 1)) || len(cert.EmailAddresses) != 0 || len(cert.URIs) != 0 || len(cert.UnknownExtKeyUsage) != 0 || len(cert.ExtKeyUsage) != 2 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth || cert.ExtKeyUsage[1] != x509.ExtKeyUsageClientAuth {
		return nil, "", errMongoInputs
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, DNSName: c.record.Request.MemberDNS, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return nil, "", errMongoInputs
	}
	stack, err := host.RenderStack(address, c.record.Request.ReplicaSet, layout)
	if err != nil {
		return nil, "", errMongoInputs
	}
	files["config/mongod.json"] = stack.MongodJSON()
	fingerprint := sha256.Sum256(cert.Raw)
	good = true
	return files, hex.EncodeToString(fingerprint[:]), nil
}
func validMongoReplicaKey(data []byte) bool {
	if len(data) != 128 {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(string(data))
	defer clear(decoded)
	return err == nil && len(decoded) == 96 && base64.StdEncoding.EncodeToString(decoded) == string(data)
}
