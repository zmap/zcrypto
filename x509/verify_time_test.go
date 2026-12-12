package x509

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	cryptox509 "crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

// verifyTimeTestChain builds a root and a leaf with the given validity period
// using the standard library, and returns the leaf and a pool holding the root,
// both parsed by this package. The root is valid for an hour on either side of
// the leaf, so only the leaf's validity period decides the result.
func verifyTimeTestChain(t *testing.T, notBefore, notAfter time.Time) (*Certificate, *CertPool) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	rootTemplate := &cryptox509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "verify time test root"},
		NotBefore:             notBefore.Add(-time.Hour),
		NotAfter:              notAfter.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              cryptox509.KeyUsageCertSign,
	}
	rootDER, err := cryptox509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("creating root certificate: %v", err)
	}
	stdRoot, err := cryptox509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("parsing root certificate: %v", err)
	}
	leafTemplate := &cryptox509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "verify time test leaf"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     cryptox509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []cryptox509.ExtKeyUsage{cryptox509.ExtKeyUsageServerAuth},
	}
	leafDER, err := cryptox509.CreateCertificate(rand.Reader, leafTemplate, stdRoot, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("creating leaf certificate: %v", err)
	}

	root, err := ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("parsing root certificate: %v", err)
	}
	leaf, err := ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("parsing leaf certificate: %v", err)
	}
	pool := NewCertPool()
	pool.AddCert(root)
	return leaf, pool
}

// checkVerifyTime verifies leaf at the given time, which may be the zero time,
// and checks that it is accepted or rejected as expired.
func checkVerifyTime(t *testing.T, leaf *Certificate, pool *CertPool, at time.Time, ok bool) {
	t.Helper()

	current, expired, _, err := leaf.Verify(VerifyOptions{Roots: pool, CurrentTime: at})
	if ok {
		if err != nil {
			t.Errorf("Verify at %s: %v", at.Format(time.RFC3339), err)
		} else if len(current) != 1 {
			t.Errorf("Verify at %s: got %d current chains, want 1", at.Format(time.RFC3339), len(current))
		}
		return
	}
	if expectCertificateInvalid(Expired)(t, 0, err) && len(expired) != 1 {
		t.Errorf("Verify at %s: got %d expired chains, want 1", at.Format(time.RFC3339), len(expired))
	}
}

// TestVerifyZeroCurrentTime tests that a zero VerifyOptions.CurrentTime means
// the current time, as documented, rather than the year 1.
func TestVerifyZeroCurrentTime(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	leaf, pool := verifyTimeTestChain(t, now.Add(-time.Hour), now.Add(time.Hour))
	checkVerifyTime(t, leaf, pool, time.Time{}, true)

	leaf, pool = verifyTimeTestChain(t, now.Add(-2*time.Hour), now.Add(-time.Hour))
	checkVerifyTime(t, leaf, pool, time.Time{}, false)
}

// TestVerifyValidityPeriodIsInclusive tests that a certificate is valid at
// exactly its notBefore and its notAfter, as RFC 5280 section 4.1.2.5
// requires, and not one second outside them.
func TestVerifyValidityPeriodIsInclusive(t *testing.T) {
	notBefore := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	notAfter := time.Date(2026, time.June, 1, 0, 0, 0, 0, time.UTC)
	leaf, pool := verifyTimeTestChain(t, notBefore, notAfter)

	checkVerifyTime(t, leaf, pool, notBefore.Add(-time.Second), false)
	checkVerifyTime(t, leaf, pool, notBefore, true)
	checkVerifyTime(t, leaf, pool, notAfter, true)
	checkVerifyTime(t, leaf, pool, notAfter.Add(time.Second), false)
}

// TestVerifyNotBeforeEqualsNotAfter tests a certificate whose validity period
// is a single instant: it is valid at that instant and expired at any other
// time, and must not trip the consistency check in FilterByDate.
func TestVerifyNotBeforeEqualsNotAfter(t *testing.T) {
	instant := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	leaf, pool := verifyTimeTestChain(t, instant, instant)

	checkVerifyTime(t, leaf, pool, instant.Add(-time.Second), false)
	checkVerifyTime(t, leaf, pool, instant, true)
	checkVerifyTime(t, leaf, pool, instant.Add(time.Second), false)
}

// TestTimeInValidityPeriodIsInclusive tests that TimeInValidityPeriod agrees
// with Verify about the endpoints of the validity period.
func TestTimeInValidityPeriodIsInclusive(t *testing.T) {
	notBefore := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	notAfter := time.Date(2026, time.June, 1, 0, 0, 0, 0, time.UTC)
	c := &Certificate{NotBefore: notBefore, NotAfter: notAfter}

	for _, test := range []struct {
		at       time.Time
		expected bool
	}{
		{notBefore.Add(-time.Second), false},
		{notBefore, true},
		{notAfter, true},
		{notAfter.Add(time.Second), false},
	} {
		if actual := c.TimeInValidityPeriod(test.at); actual != test.expected {
			t.Errorf("TimeInValidityPeriod(%s) = %t, want %t", test.at.Format(time.RFC3339), actual, test.expected)
		}
	}
}
