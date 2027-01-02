package x509

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"math/big"
	"reflect"
	"testing"
	"time"

	"github.com/zmap/zcrypto/encoding/asn1"
	"github.com/zmap/zcrypto/x509/pkix"
)

func TestParseNameConstraintsPermittedAndExcluded(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	id := asn1.ObjectIdentifier{1, 2, 3, 4}
	edi := pkix.EDIPartyName{NameAssigner: "assigner", PartyName: "party"}

	tests := map[string]struct {
		value  interface{}
		params string
		check  func(t *testing.T, c *Certificate)
	}{
		"registeredID": {
			value:  id,
			params: "tag:8",
			check: func(t *testing.T, c *Certificate) {
				want := []GeneralSubtreeOid{{Data: id}}
				if !reflect.DeepEqual(c.PermittedRegisteredIDs, want) {
					t.Errorf("permitted: got %v, want %v", c.PermittedRegisteredIDs, want)
				}
				if !reflect.DeepEqual(c.ExcludedRegisteredIDs, want) {
					t.Errorf("excluded: got %v, want %v", c.ExcludedRegisteredIDs, want)
				}
			},
		},
		"ediPartyName": {
			value:  edi,
			params: "tag:5",
			check: func(t *testing.T, c *Certificate) {
				want := []GeneralSubtreeEdi{{Data: edi}}
				if !reflect.DeepEqual(c.PermittedEdiPartyNames, want) {
					t.Errorf("permitted: got %v, want %v", c.PermittedEdiPartyNames, want)
				}
				if !reflect.DeepEqual(c.ExcludedEdiPartyNames, want) {
					t.Errorf("excluded: got %v, want %v", c.ExcludedEdiPartyNames, want)
				}
			},
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			raw, err := asn1.MarshalWithParams(test.value, test.params)
			if err != nil {
				t.Fatal(err)
			}
			subtrees := []generalSubtree{{Value: asn1.RawValue{FullBytes: raw}}}
			extension, err := asn1.Marshal(nameConstraints{Permitted: subtrees, Excluded: subtrees})
			if err != nil {
				t.Fatal(err)
			}

			template := &Certificate{
				SerialNumber:    big.NewInt(1),
				Subject:         pkix.Name{CommonName: "test"},
				NotBefore:       time.Unix(1000, 0),
				NotAfter:        time.Unix(100000, 0),
				ExtraExtensions: []pkix.Extension{{Id: oidExtensionNameConstraints, Value: extension}},
			}
			der, err := CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
			if err != nil {
				t.Fatal(err)
			}
			cert, err := ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			test.check(t, cert)
		})
	}
}
