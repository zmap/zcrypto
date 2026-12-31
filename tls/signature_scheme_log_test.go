package tls

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"testing"
	"time"
)

type invalidSignatureSigner struct {
	crypto.Signer
}

func (s invalidSignatureSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return []byte{0}, nil
}

func TestCertificateVerifySchemeBeforeFinished(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certMsg := &certificateMsgTLS13{certificate: selfSignedTestCertificate(t, key)}
	transcript := crypto.SHA256.New()
	transcript.Write(certMsg.marshal())
	signature, err := key.Sign(rand.Reader, signedMessage(crypto.SHA256, serverSignatureContext, transcript), crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	cv := &certificateVerifyMsg{
		hasSignatureAlgorithm: true,
		signatureAlgorithm:    ECDSAWithP256AndSHA256,
		signature:             signature,
	}
	cli := Client(&brokenConn{}, &Config{InsecureSkipVerify: true})
	cli.vers = VersionTLS13
	cli.handshakeLog = new(ServerHandshake)
	cli.hand.Write(certMsg.marshal())
	cli.hand.Write(cv.marshal())
	hs := &clientHandshakeStateTLS13{c: cli, transcript: crypto.SHA256.New()}
	if err := hs.readServerCertificate(); err != nil {
		t.Fatal(err)
	}
	log := cli.GetHandshakeLog()
	if log.ServerCertificateVerify == nil || log.ServerCertificateVerify.SignatureScheme != uint16(cv.signatureAlgorithm) {
		t.Fatalf("verified CertificateVerify log = %+v", log.ServerCertificateVerify)
	}
	if log.ServerFinished != nil || cli.ConnectionState().HandshakeComplete {
		t.Fatal("handshake completed without a server Finished")
	}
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
		{"TLS12-DHE", VersionTLS12, PKCS1WithSHA256, testRSAPrivateKey, TLS_DHE_RSA_WITH_AES_128_GCM_SHA256},
		{"TLS13-ECDSA", VersionTLS13, ECDSAWithP256AndSHA256, ecdsaKey, 0},
		{"TLS13-PSS", VersionTLS13, PSSWithSHA256, testRSAPrivateKey, 0},
	} {
		for _, invalid := range []bool{false, true} {
			if invalid && tc.name != "TLS12-ECDSA" && tc.name != "TLS13-ECDSA" {
				continue
			}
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
				if tc.cipher == TLS_DHE_RSA_WITH_AES_128_GCM_SHA256 {
					serverConfig.SignatureAndHashes = []SigAndHash{{Signature: signatureRSA, Hash: hashSHA256}}
				}
				clientConfig := &Config{
					InsecureSkipVerify: true,
					MinVersion:         tc.version,
					MaxVersion:         tc.version,
				}
				if tc.cipher == TLS_DHE_RSA_WITH_AES_128_GCM_SHA256 {
					clientConfig.ForceSuites = true
				}
				if tc.cipher != 0 {
					clientConfig.CipherSuites = []uint16{tc.cipher}
					serverConfig.CipherSuites = []uint16{tc.cipher}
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
				serverHandshakeErr := <-serverErr
				if (err != nil) != invalid {
					t.Fatalf("client handshake error = %v, server handshake error = %v, invalid = %v", err, serverHandshakeErr, invalid)
				}
				if (serverHandshakeErr != nil) != invalid {
					t.Fatalf("server handshake error = %v, invalid = %v", serverHandshakeErr, invalid)
				}
				log := cli.GetHandshakeLog()
				if invalid {
					if log.ServerKeyExchange != nil || log.ServerCertificateVerify != nil {
						t.Fatal("rejected server signature was logged")
					}
					return
				}
				b, err := json.Marshal(log)
				if err != nil {
					t.Fatal(err)
				}
				var fields map[string]json.RawMessage
				if err := json.Unmarshal(b, &fields); err != nil {
					t.Fatal(err)
				}
				var signatureJSON []byte
				if tc.version == VersionTLS13 {
					if cv := log.ServerCertificateVerify; cv == nil || cv.SignatureScheme != uint16(tc.scheme) {
						t.Fatalf("CertificateVerify log = %+v, want scheme %#04x", cv, tc.scheme)
					}
					if log.ServerKeyExchange != nil {
						t.Fatal("TLS 1.3 logged a ServerKeyExchange")
					}
					signatureJSON = fields["server_certificate_verify"]
				} else {
					if log.ServerCertificateVerify != nil || fields["server_certificate_verify"] != nil {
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
					if !sig.Valid {
						t.Fatal("server signature logged as invalid")
					}
					var skx map[string]json.RawMessage
					if err := json.Unmarshal(fields["server_key_exchange"], &skx); err != nil {
						t.Fatal(err)
					}
					signatureJSON = skx["signature"]
				}
				var signatureFields map[string]json.RawMessage
				if err := json.Unmarshal(signatureJSON, &signatureFields); err != nil {
					t.Fatal(err)
				}
				raw, present := signatureFields["signature_scheme"]
				if present != (tc.version >= VersionTLS12) {
					t.Fatalf("unexpected signature scheme JSON presence: %s", signatureJSON)
				}
				if present {
					var scheme uint16
					if err := json.Unmarshal(raw, &scheme); err != nil || scheme != uint16(tc.scheme) {
						t.Fatalf("unexpected signature scheme JSON value: %s", signatureJSON)
					}
				}
			})
		}
	}
}
