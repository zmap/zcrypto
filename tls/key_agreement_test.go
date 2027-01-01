package tls

import (
	"crypto/rand"
	"math/big"
	"testing"
)

// dhePrimeOfBits returns an odd number with exactly the given bit length. The
// client's key share only does modular arithmetic, so it need not be prime.
func dhePrimeOfBits(t *testing.T, bits int) *big.Int {
	top := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	p, err := rand.Int(rand.Reader, top)
	if err != nil {
		t.Fatal(err)
	}
	p.Or(p, top)
	return p.SetBit(p, 0, 1)
}

// TestDHEClientKeyExchangePrimeSize checks that the client does not start the
// modular exponentiations for a DH prime that a server made far larger than any
// real group.
func TestDHEClientKeyExchangePrimeSize(t *testing.T) {
	for _, test := range []struct {
		bits   int
		reject bool
	}{
		{1024, false},
		{2048, false},
		{maxDHPrimeBits, false},
		{maxDHPrimeBits + 1, true},
		{16384, true},
	} {
		ka := &dheKeyAgreement{
			p:       dhePrimeOfBits(t, test.bits),
			g:       big.NewInt(2),
			yTheirs: big.NewInt(3),
		}
		_, ckx, err := ka.generateClientKeyExchange(&Config{}, &clientHelloMsg{}, nil)
		if test.reject {
			if err == nil {
				t.Errorf("%d-bit DH prime: generateClientKeyExchange succeeded, want an error", test.bits)
			}
			continue
		}
		if err != nil {
			t.Errorf("%d-bit DH prime: %v", test.bits, err)
			continue
		}
		if ckx == nil || len(ckx.ciphertext) < 3 {
			t.Errorf("%d-bit DH prime: no ClientKeyExchange", test.bits)
		}
	}
}
