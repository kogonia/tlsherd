package certutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func TestCoversDomainWildcard(t *testing.T) {
	if !CoversDomain([]string{"*.example.com"}, "", "foo.example.com") {
		t.Fatal("wildcard should cover subdomain")
	}
	if CoversDomain([]string{"*.example.com"}, "", "example.com") {
		t.Fatal("wildcard should not cover apex")
	}
	if !CoversDomain([]string{"example.com"}, "", "example.com") {
		t.Fatal("exact should cover")
	}
}

func TestParseBundleMatch(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com", "*.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	p, err := ParseBundle(certPEM, keyPEM, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !CoversDomain(p.SANs, p.SubjectCN, "example.com") {
		t.Fatal("should cover example.com")
	}
	if p.Fingerprint == "" {
		t.Fatal("missing fingerprint")
	}
	if p.LeafSHA256 == "" || p.LeafSHA256 == p.Fingerprint {
		t.Fatalf("leaf %q fingerprint %q", p.LeafSHA256, p.Fingerprint)
	}
	if !p.MatchesFingerprint(p.Fingerprint) || !p.MatchesFingerprint(p.LeafSHA256) {
		t.Fatal("MatchesFingerprint should accept bundle or leaf id")
	}
}

func TestBundleFingerprintChangesWithChain(t *testing.T) {
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	makeCA := func(cn string, serial int64) ([]byte, *x509.Certificate, *ecdsa.PrivateKey) {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return der, c, key
	}
	ca1DER, ca1, ca1Key := makeCA("ca-1", 1)
	ca2DER, _, _ := makeCA("ca-2", 2)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "app.example.com"},
		DNSNames:  []string{"app.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	// Same leaf signed by two issuers is a different leaf; re-sign is not possible
	// without a new signature. Use the same leaf DER with two different chain PEMs
	// by signing once, then swapping the intermediate PEM for fingerprinting.
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca1, &leafKey.PublicKey, ca1Key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	chain1 := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca1DER})
	chain2 := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca2DER})
	p1, err := ParseBundle(certPEM, keyPEM, chain1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	p2, err := ParseBundle(certPEM, keyPEM, chain2, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if p1.LeafSHA256 != p2.LeafSHA256 {
		t.Fatal("same leaf must keep leaf_sha256")
	}
	if p1.Fingerprint == p2.Fingerprint {
		t.Fatal("different chain must change bundle fingerprint")
	}
}

func TestParseBundleFullchainInCertFile(t *testing.T) {
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "app.example.com"},
		DNSNames:     []string{"app.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	fullchain := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...,
	)
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	p, err := ParseBundle(fullchain, keyPEM, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Chain) != 1 {
		t.Fatalf("chain len = %d, want 1 intermediate", len(p.Chain))
	}
	if p.ChainWarning != "" {
		t.Fatalf("unexpected chain warning: %s", p.ChainWarning)
	}
	if p.SubjectCN != "app.example.com" {
		t.Fatalf("cn = %q", p.SubjectCN)
	}
}
