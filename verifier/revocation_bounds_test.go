package verifier

import (
	"context"
	"strings"
	"testing"

	"github.com/zmap/zcrypto/x509"
)

func TestCheckOCSPAndCRLEmptyURLSlices(t *testing.T) {
	ctx := context.Background()

	t.Run("CheckOCSP empty IssuingCertificateURL", func(t *testing.T) {
		cert := &x509.Certificate{IssuingCertificateURL: []string{}}
		_, _, err := CheckOCSP(ctx, cert, nil)
		if err == nil || !strings.Contains(err.Error(), "issuing party") {
			t.Fatalf("expected missing issuing party error, got %v", err)
		}
	})

	t.Run("CheckOCSP empty OCSPServer", func(t *testing.T) {
		cert, _, issuer, _ := parseCertPEM()
		cert.OCSPServer = nil
		_, _, err := CheckOCSP(ctx, cert, issuer)
		if err == nil || !strings.Contains(err.Error(), "OCSP server") {
			t.Fatalf("expected missing OCSP server error, got %v", err)
		}
	})

	t.Run("CheckCRL empty CRLDistributionPoints", func(t *testing.T) {
		cert := &x509.Certificate{}
		_, _, err := CheckCRL(ctx, cert, nil)
		if err == nil || !strings.Contains(err.Error(), "CRL distribution point") {
			t.Fatalf("expected missing CRL distribution point error, got %v", err)
		}
	})
}
