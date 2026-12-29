// Package host builds the private material consumed by the deployment executor.
package host

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"time"
)

// Secret requires an explicit copy operation before handing bytes to a secure sink.
// It must never be embedded in a plan, journal, command argument, or diagnostic.
type Secret struct{ copyBytes func() []byte }

func (Secret) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, "[REDACTED]") }
func (Secret) String() string                 { return "[REDACTED]" }
func (Secret) GoString() string               { return "[REDACTED]" }
func (Secret) MarshalJSON() ([]byte, error)   { return nil, errors.New("secret serialization forbidden") }
func (Secret) MarshalText() ([]byte, error)   { return nil, errors.New("secret serialization forbidden") }
func (s Secret) CopyBytes() []byte {
	if s.copyBytes == nil {
		return nil
	}
	return s.copyBytes()
}

// Keep bytes in a closure: fmt's special %p error path bypasses Formatter and
// otherwise exposes private slice fields. A closure formats only its address.
func newSecret(data []byte) Secret {
	owned := append([]byte(nil), data...)
	return Secret{copyBytes: func() []byte { return append([]byte(nil), owned...) }}
}

// Authority is host-side signing material. Only CertificatePEM may leave the
// host for controller review. The private key stays in root-only host storage
// and may be sent by the host to a separately authorized escrow sink.
type Authority struct {
	cert *x509.Certificate
	key  *rsa.PrivateKey
}

func (Authority) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, "[PRIVATE AUTHORITY]") }
func (Authority) String() string                 { return "[PRIVATE AUTHORITY]" }
func (Authority) GoString() string               { return "[PRIVATE AUTHORITY]" }
func (Authority) MarshalJSON() ([]byte, error) {
	return nil, errors.New("authority serialization forbidden")
}
func (Authority) MarshalText() ([]byte, error) {
	return nil, errors.New("authority serialization forbidden")
}
func (a Authority) CertificatePEM() []byte {
	if a.cert == nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.cert.Raw})
}
func (a Authority) EscrowKey() Secret {
	if a.key == nil {
		return Secret{}
	}
	return newSecret(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(a.key)}))
}

// NewAuthority creates a path-length-zero CA with an explicit, bounded lifetime.
func NewAuthority(now time.Time, lifetime time.Duration) (Authority, error) {
	if !validTime(now) || lifetime < 24*time.Hour || lifetime > 5*365*24*time.Hour {
		return Authority{}, errors.New("invalid authority validity")
	}
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return Authority{}, errors.New("authority key generation failed")
	}
	serial, err := serialNumber()
	if err != nil {
		return Authority{}, err
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "CtrlDB private deployment CA"}, NotBefore: now.UTC().Add(-5 * time.Minute), NotAfter: now.UTC().Add(lifetime), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return Authority{}, errors.New("authority certificate generation failed")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return Authority{}, errors.New("authority certificate parsing failed")
	}
	return Authority{cert: cert, key: key}, nil
}

// IssueServer issues a fresh key and certificate for exactly one canonical DNS
// name, private IPv4 address, and 127.0.0.1 for TLS-verified local administration
// and first-user setup. No wildcard or public address is added. Renewal must
// precede authority expiry.
func (a Authority) IssueServer(dnsName string, address netip.Addr, now time.Time, lifetime time.Duration) (Secret, error) {
	if a.cert == nil || a.key == nil || !validTime(now) || !validDNS(dnsName) || !address.Is4() || !address.IsPrivate() || lifetime < time.Hour || lifetime > 90*24*time.Hour || now.Before(a.cert.NotBefore) || !now.Add(lifetime).Before(a.cert.NotAfter) {
		return Secret{}, errors.New("invalid server certificate request")
	}
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return Secret{}, errors.New("server key generation failed")
	}
	serial, err := serialNumber()
	if err != nil {
		return Secret{}, err
	}
	start := now.UTC().Add(-5 * time.Minute)
	if start.Before(a.cert.NotBefore) {
		start = a.cert.NotBefore
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: dnsName}, DNSNames: []string{dnsName}, IPAddresses: []net.IP{net.IP(address.AsSlice()), net.IPv4(127, 0, 0, 1)}, NotBefore: start, NotAfter: now.UTC().Add(lifetime), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, a.cert, &key.PublicKey, a.key)
	if err != nil {
		return Secret{}, errors.New("server certificate generation failed")
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	data = append(data, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})...)
	return newSecret(data), nil
}

// NewReplicaKey produces a MongoDB-compatible base64 key from 96 random bytes.
func NewReplicaKey() (Secret, error) {
	raw := make([]byte, 96)
	if _, err := rand.Read(raw); err != nil {
		return Secret{}, errors.New("replica key generation failed")
	}
	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(raw)))
	base64.StdEncoding.Encode(encoded, raw)
	clear(raw)
	return newSecret(encoded), nil
}
func serialNumber() (*big.Int, error) {
	// Positive 159-bit serial, never zero; distinct issuance uses fresh randomness.
	value, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 159))
	if err != nil {
		return nil, errors.New("certificate serial generation failed")
	}
	return value.Add(value, big.NewInt(1)), nil
}
func validTime(t time.Time) bool { return !t.IsZero() && t.Year() >= 2020 && t.Year() <= 9990 }
func validDNS(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") || net.ParseIP(name) != nil {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

// NewDatabasePassword creates 256 bits of entropy in the fixed host-script
// transport alphabet. Callers must deliver it through a root-only secret sink.
func NewDatabasePassword() (Secret, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return Secret{}, errors.New("database password generation failed")
	}
	encoded := make([]byte, base64.RawURLEncoding.EncodedLen(len(raw)))
	base64.RawURLEncoding.Encode(encoded, raw)
	clear(raw)
	return newSecret(encoded), nil
}
