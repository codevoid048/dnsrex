package probe

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/codevoid048/dnsrex/internal/textsafe"
)

// TLS problem codes, most severe first.
const (
	TLSExpired      = "expired"
	TLSNotYetValid  = "not yet valid"
	TLSHostMismatch = "hostname mismatch"
	TLSSelfSigned   = "self-signed"
	TLSUntrusted    = "untrusted chain"
	TLSInvalid      = "invalid"
)

// TLSInfo describes the probed host's certificate and connection.
type TLSInfo struct {
	Valid     bool      `json:"valid"`
	Problem   string    `json:"problem,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	Version   string    `json:"version"`
	Legacy    bool      `json:"legacy_protocol,omitempty"` // TLS 1.0 or 1.1
	Cipher    string    `json:"cipher"`
	ALPN      string    `json:"alpn,omitempty"`
	Subject   string    `json:"subject,omitempty"`
	Issuer    string    `json:"issuer,omitempty"`
	IssuerOrg string    `json:"issuer_org,omitempty"`
	SANs      []string  `json:"sans,omitempty"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	Key       string    `json:"key,omitempty"`
	SigAlg    string    `json:"signature_algorithm,omitempty"`
	Serial    string    `json:"serial,omitempty"`
	SHA256    string    `json:"sha256,omitempty"`
	ChainLen  int       `json:"chain_length"`
}

// DaysLeft until expiry (negative once expired).
func (t *TLSInfo) DaysLeft(now time.Time) int {
	return int(t.NotAfter.Sub(now).Hours() / 24)
}

func inspectTLS(cs *tls.ConnectionState, host string, now time.Time, roots *x509.CertPool) *TLSInfo {
	if cs == nil || len(cs.PeerCertificates) == 0 {
		return nil
	}
	leaf := cs.PeerCertificates[0]
	info := &TLSInfo{
		Version:   tls.VersionName(cs.Version),
		Legacy:    cs.Version < tls.VersionTLS12,
		Cipher:    tls.CipherSuiteName(cs.CipherSuite),
		ALPN:      cs.NegotiatedProtocol,
		Subject:   textsafe.Clean(leaf.Subject.CommonName, 200),
		Issuer:    textsafe.Clean(issuerName(leaf), 200),
		IssuerOrg: textsafe.Clean(strings.Join(leaf.Issuer.Organization, ", "), 200),
		NotBefore: leaf.NotBefore.UTC(),
		NotAfter:  leaf.NotAfter.UTC(),
		Key:       keyDesc(leaf),
		SigAlg:    leaf.SignatureAlgorithm.String(),
		Serial:    leaf.SerialNumber.Text(16),
		ChainLen:  len(cs.PeerCertificates),
	}
	sum := sha256.Sum256(leaf.Raw)
	info.SHA256 = hex.EncodeToString(sum[:])
	for i, n := range leaf.DNSNames {
		if i >= 200 {
			break
		}
		info.SANs = append(info.SANs, textsafe.Clean(strings.ToLower(n), 255))
	}
	for _, ip := range leaf.IPAddresses {
		info.SANs = append(info.SANs, ip.String())
	}

	pool := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		pool.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: pool, CurrentTime: now, Roots: roots})
	info.Problem, info.Detail = classify(leaf, host, now, err)
	info.Valid = info.Problem == ""
	return info
}

// classify picks the single most useful problem. Expiry is checked first
// because Verify reports only one error.
func classify(leaf *x509.Certificate, host string, now time.Time, err error) (string, string) {
	switch {
	case now.After(leaf.NotAfter):
		return TLSExpired, "expired " + leaf.NotAfter.UTC().Format("2006-01-02")
	case now.Before(leaf.NotBefore):
		return TLSNotYetValid, "valid from " + leaf.NotBefore.UTC().Format("2006-01-02")
	}
	if leaf.VerifyHostname(host) != nil {
		return TLSHostMismatch, "certificate does not cover " + host
	}
	if err == nil {
		return "", ""
	}
	var ua x509.UnknownAuthorityError
	if errors.As(err, &ua) {
		// CheckSignatureFrom rejects non-CA parents, and most self-signed
		// leaves are not CAs, so verify the signature directly.
		if bytes.Equal(leaf.RawIssuer, leaf.RawSubject) &&
			leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil {
			return TLSSelfSigned, "certificate signs itself"
		}
		return TLSUntrusted, textsafe.Clean(err.Error(), 200)
	}
	return TLSInvalid, textsafe.Clean(err.Error(), 200)
}

func issuerName(c *x509.Certificate) string {
	o := strings.Join(c.Issuer.Organization, ", ")
	cn := c.Issuer.CommonName
	switch {
	case o != "" && cn != "" && !strings.Contains(cn, o):
		return o + " " + cn
	case cn != "":
		return cn
	}
	return o
}

func keyDesc(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA " + strconv.Itoa(k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return c.PublicKeyAlgorithm.String()
}
