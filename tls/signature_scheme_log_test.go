package tls

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/zmap/zcrypto/x509"
)

type invalidSignatureSigner struct {
	crypto.Signer
}

func (s invalidSignatureSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return []byte{0}, nil
}

func TestSignatureSchemeHandshakeLog(t *testing.T) {
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		version uint16
		scheme  SignatureScheme
		key     crypto.Signer
		cipher  uint16
	}{
		{"TLS10", VersionTLS10, ECDSAWithP256AndSHA256, ecdsaKey, TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA},
		{"TLS11", VersionTLS11, ECDSAWithP256AndSHA256, ecdsaKey, TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA},
		{"TLS12-ECDSA", VersionTLS12, ECDSAWithP256AndSHA256, ecdsaKey, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		{"TLS12-PSS", VersionTLS12, PSSWithSHA256, testRSAPrivateKey, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		{"TLS13-ECDSA", VersionTLS13, ECDSAWithP256AndSHA256, ecdsaKey, 0},
		{"TLS13-PSS", VersionTLS13, PSSWithSHA256, testRSAPrivateKey, 0},
	} {
		for _, invalid := range []bool{false, true} {
			name := tc.name + "/valid"
			if invalid {
				name = tc.name + "/invalid"
			}
			t.Run(name, func(t *testing.T) {
				cert := selfSignedTestCertificate(t, tc.key)
				cert.SupportedSignatureAlgorithms = []SignatureScheme{tc.scheme}
				if invalid {
					cert.PrivateKey = invalidSignatureSigner{tc.key}
				}
				serverConfig := &Config{
					Certificates: []Certificate{cert},
					MinVersion:   tc.version,
					MaxVersion:   tc.version,
				}
				clientConfig := &Config{
					InsecureSkipVerify: true,
					MinVersion:         tc.version,
					MaxVersion:         tc.version,
				}
				if tc.cipher != 0 {
					clientConfig.CipherSuites = []uint16{tc.cipher}
				}
				c, s := localPipe(t)
				defer c.Close()
				defer s.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				s.SetDeadline(time.Now().Add(10 * time.Second))
				serverErr := make(chan error, 1)
				go func() {
					srv := Server(s, serverConfig)
					serverErr <- srv.Handshake()
				}()
				cli := Client(c, clientConfig)
				err := cli.Handshake()
				if (err != nil) != invalid {
					t.Fatalf("client handshake error = %v, invalid = %v", err, invalid)
				}
				if err := <-serverErr; (err != nil) != invalid {
					t.Fatalf("server handshake error = %v, invalid = %v", err, invalid)
				}
				log := cli.GetHandshakeLog()
				if tc.version == VersionTLS13 {
					if cv := log.ServerCertificateVerify; cv == nil || cv.SignatureScheme != uint16(tc.scheme) {
						t.Fatalf("CertificateVerify log = %+v, want scheme %#04x", cv, tc.scheme)
					}
					if log.ServerKeyExchange != nil {
						t.Fatal("TLS 1.3 logged a ServerKeyExchange")
					}
				} else {
					if log.ServerCertificateVerify != nil {
						t.Fatal("pre-TLS 1.3 logged a server CertificateVerify")
					}
					if log.ServerKeyExchange == nil || log.ServerKeyExchange.Signature == nil {
						t.Fatal("missing ServerKeyExchange signature")
					}
					sig := log.ServerKeyExchange.Signature
					if tc.version < VersionTLS12 {
						if sig.SignatureScheme != nil {
							t.Fatalf("pre-TLS 1.2 signature scheme = %v", *sig.SignatureScheme)
						}
					} else if sig.SignatureScheme == nil || *sig.SignatureScheme != uint16(tc.scheme) {
						t.Fatalf("signature scheme = %v, want %#04x", sig.SignatureScheme, tc.scheme)
					}
					if sig.Valid == invalid {
						t.Fatalf("signature valid = %v, invalid = %v", sig.Valid, invalid)
					}
				}
			})
		}
	}
}

func TestCertificateVerifySchemePartialLog(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version uint16
		body    []byte
		want    *uint16
		valid   bool
	}{
		{"known", VersionTLS13, []byte{8, 4, 0, 1, 1}, schemePointer(0x0804), true},
		{"unknown", VersionTLS13, []byte{0xff, 0xff, 0, 1, 1}, schemePointer(0xffff), true},
		{"zero", VersionTLS13, []byte{0, 0, 0, 1, 1}, schemePointer(0), true},
		{"no-scheme", VersionTLS13, nil, nil, false},
		{"half-scheme", VersionTLS13, []byte{8}, nil, false},
		{"missing-length", VersionTLS13, []byte{8, 4}, schemePointer(0x0804), false},
		{"half-length", VersionTLS13, []byte{8, 4, 0}, schemePointer(0x0804), false},
		{"short-signature", VersionTLS13, []byte{8, 4, 0, 2, 1}, schemePointer(0x0804), false},
		{"TLS12", VersionTLS12, []byte{4, 3, 0, 1, 1}, nil, true},
		{"TLS11", VersionTLS11, []byte{0, 1, 1}, nil, true},
		{"TLS10", VersionTLS10, []byte{0, 1, 1}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cli := Client(&brokenConn{}, &Config{})
			cli.vers = tc.version
			cli.handshakeLog = new(ServerHandshake)
			cli.hand.Write(append([]byte{typeCertificateVerify, 0, 0, byte(len(tc.body))}, tc.body...))
			_, err := cli.readHandshake()
			if (err == nil) != tc.valid {
				t.Fatalf("readHandshake error = %v, valid = %v", err, tc.valid)
			}
			log := cli.GetHandshakeLog()
			if tc.want == nil {
				if log.ServerCertificateVerify != nil {
					t.Fatalf("unexpected CertificateVerify log: %+v", log.ServerCertificateVerify)
				}
			} else if log.ServerCertificateVerify == nil || log.ServerCertificateVerify.SignatureScheme != *tc.want {
				t.Fatalf("CertificateVerify log = %+v, want %#04x", log.ServerCertificateVerify, *tc.want)
			}
			b, err := json.Marshal(log)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(b, &fields); err != nil {
				t.Fatal(err)
			}
			if _, present := fields["server_certificate_verify"]; present != (tc.want != nil) {
				t.Fatalf("unexpected JSON presence: %s", b)
			}
			if tc.want != nil {
				var cv map[string]uint16
				if err := json.Unmarshal(fields["server_certificate_verify"], &cv); err != nil {
					t.Fatal(err)
				}
				if got, ok := cv["signature_scheme"]; !ok || got != *tc.want {
					t.Fatalf("unexpected JSON scheme: %s", b)
				}
			}
		})
	}
}

func schemePointer(scheme uint16) *uint16 {
	return &scheme
}

func TestCertificateVerifyUnsupportedSchemeLog(t *testing.T) {
	cert := selfSignedTestCertificate(t, testRSAPrivateKey)
	for _, scheme := range []uint16{0, 0xffff} {
		cli := Client(&brokenConn{}, &Config{InsecureSkipVerify: true})
		cli.vers = VersionTLS13
		cli.handshakeLog = new(ServerHandshake)
		certMsg := &certificateMsgTLS13{certificate: cert}
		cv := &certificateVerifyMsg{
			hasSignatureAlgorithm: true,
			signatureAlgorithm:    SignatureScheme(scheme),
			signature:             []byte{1},
		}
		cli.hand.Write(certMsg.marshal())
		cli.hand.Write(cv.marshal())
		hs := &clientHandshakeStateTLS13{c: cli, transcript: crypto.SHA256.New()}
		err := hs.readServerCertificate()
		if err == nil || !strings.Contains(err.Error(), "invalid signature algorithm") {
			t.Fatalf("scheme %#04x: expected algorithm rejection, got %v", scheme, err)
		}
		if got := cli.GetHandshakeLog().ServerCertificateVerify; got == nil || got.SignatureScheme != scheme {
			t.Fatalf("scheme %#04x: CertificateVerify log = %+v", scheme, got)
		}
	}
}

func TestServerKeyExchangeSchemePartialLog(t *testing.T) {
	params, err := generateECDHEParameters(rand.Reader, X25519)
	if err != nil {
		t.Fatal(err)
	}
	public := params.PublicKey()
	for _, tc := range []struct {
		name string
		sig  []byte
		want *uint16
	}{
		{"absent", nil, nil},
		{"half-scheme", []byte{8}, nil},
		{"missing-length", []byte{8, 4}, schemePointer(0x0804)},
		{"half-length", []byte{8, 4, 0}, schemePointer(0x0804)},
		{"short-signature", []byte{8, 4, 0, 2, 1}, schemePointer(0x0804)},
		{"unsupported", []byte{0xff, 0xff, 0, 0}, schemePointer(0xffff)},
		{"zero", []byte{0, 0, 0, 0}, schemePointer(0)},
	} {
		for _, dhe := range []bool{false, true} {
			name := tc.name + "/ECDHE"
			if dhe {
				name = tc.name + "/DHE"
			}
			t.Run(name, func(t *testing.T) {
				var ka keyAgreement
				var key []byte
				auth := &signedKeyAgreement{version: VersionTLS12, sigType: signatureRSA}
				if dhe {
					ka = &dheKeyAgreement{auth: auth}
					key = []byte{0, 1, 23, 0, 1, 2, 0, 1, 4}
				} else {
					ka = &ecdheKeyAgreement{version: VersionTLS12, isRSA: true, auth: auth}
					key = append([]byte{3, byte(X25519 >> 8), byte(X25519), byte(len(public))}, public...)
				}
				skx := &serverKeyExchangeMsg{key: append(key, tc.sig...)}
				hello := &clientHelloMsg{supportedSignatureAlgorithms: supportedSignatureAlgorithms}
				if err := ka.processServerKeyExchange(&Config{}, hello, &serverHelloMsg{}, &x509.Certificate{}, skx); err == nil {
					t.Fatal("expected invalid ServerKeyExchange")
				}
				log := skx.MakeLog(ka)
				got := log.Signature.SignatureScheme
				if tc.want == nil {
					if got != nil {
						t.Fatalf("unexpected scheme %#04x", *got)
					}
				} else if got == nil || *got != *tc.want {
					t.Fatalf("scheme = %v, want %#04x", got, *tc.want)
				}
				b, err := json.Marshal(log.Signature)
				if err != nil {
					t.Fatal(err)
				}
				var fields map[string]json.RawMessage
				if err := json.Unmarshal(b, &fields); err != nil {
					t.Fatal(err)
				}
				raw, present := fields["signature_scheme"]
				if present != (tc.want != nil) {
					t.Fatalf("unexpected JSON presence: %s", b)
				}
				if tc.want != nil {
					var scheme uint16
					if err := json.Unmarshal(raw, &scheme); err != nil || scheme != *tc.want {
						t.Fatalf("unexpected JSON scheme: %s", b)
					}
				}
			})
		}
	}
}
