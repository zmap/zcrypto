package x509

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	stdx509 "crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"
)

func sigChecksCert(t *testing.T, subj pkix.Name, pub *ecdsa.PublicKey, issuer pkix.Name, issuerKey *ecdsa.PrivateKey, ca bool, serial int64) *Certificate {
	t.Helper()
	tmpl := &stdx509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               subj,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  ca,
		KeyUsage:              stdx509.KeyUsageCertSign | stdx509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []stdx509.ExtKeyUsage{stdx509.ExtKeyUsageServerAuth},
	}
	if !ca {
		tmpl.DNSNames = []string{"leaf.example"}
	}
	der, err := stdx509.CreateCertificate(rand.Reader, tmpl, &stdx509.Certificate{Subject: issuer}, pub, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A pool of intermediates that all share one subject and one key makes every
// intermediate a candidate parent of every other one (the shape of
// CVE-2018-16875). Verify must give up after maxChainSignatureChecks signature
// checks instead of doing a quadratic number of them.
func TestVerifySignatureCheckLimit(t *testing.T) {
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootName := pkix.Name{CommonName: "Root"}
	roots := NewCertPool()
	roots.AddCert(sigChecksCert(t, rootName, &rootKey.PublicKey, rootName, rootKey, true, 1))

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	name := pkix.Name{CommonName: "X"}
	intermediates := NewCertPool()
	for i := 0; i < 2*maxChainSignatureChecks; i++ {
		intermediates.AddCert(sigChecksCert(t, name, &key.PublicKey, name, key, true, int64(100+i)))
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := sigChecksCert(t, pkix.Name{CommonName: "leaf"}, &leafKey.PublicKey, name, key, false, 99999)

	_, _, _, err = leaf.Verify(VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: time.Now()})
	if err == nil || !strings.Contains(err.Error(), "signature check attempts limit reached") {
		t.Fatalf("Verify with %d same-key intermediates: got %v, want the signature check limit error", intermediates.Size(), err)
	}
}
