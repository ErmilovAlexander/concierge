package seal

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/google/uuid"
)

func TestEnvelopeBindsContext(t *testing.T) {
	for _, suite := range []Suite{AES, GOST} {
		t.Run(string(suite), func(t *testing.T) {
			key, value := RandomKey(), []byte("secret")
			project, secret := uuid.New(), uuid.New()
			encrypted, wrapped, err := suite.Encrypt(key, value, project, secret, 7)
			if err != nil {
				t.Fatal(err)
			}
			again, newWrap, err := suite.Encrypt(key, value, project, secret, 7)
			if err != nil || bytes.Equal(again, encrypted) || bytes.Equal(newWrap, wrapped) {
				t.Fatalf("envelope reuse: %v", err)
			}
			decrypted, err := suite.Decrypt(key, encrypted, wrapped, project, secret, 7)
			if err != nil || !bytes.Equal(value, decrypted) {
				t.Fatalf("round trip: %v", err)
			}
			if _, err := suite.Decrypt(key, encrypted, wrapped, project, secret, 8); err == nil {
				t.Fatal("accepted a different version")
			}
			if _, err := suite.Decrypt(key, encrypted, newWrap, project, secret, 7); err == nil {
				t.Fatal("accepted another DEK")
			}
			encrypted[len(encrypted)-1] ^= 1
			if _, err := suite.Decrypt(key, encrypted, wrapped, project, secret, 7); err == nil {
				t.Fatal("accepted ciphertext tampering")
			}
		})
	}
}

func TestKuznyechikMGMVector(t *testing.T) {
	decode := func(s string) []byte {
		data, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	key := decode("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef")
	nonce := decode("1122334455667700ffeeddccbbaa9988")
	aad := decode("0202020202020202010101010101010104040404040404040303030303030303ea0505050505050505")
	plaintext := decode("1122334455667700ffeeddccbbaa998800112233445566778899aabbcceeff0a" +
		"112233445566778899aabbcceeff0a002233445566778899aabbcceeff0a0011aabbcc")
	want := decode("a9757b8147956e9055b8a33de89f42fc8075d2212bf9fd5bd3f7069aadc16b39" +
		"497ab15915a6ba85936b5d0ea9f6851cc60c14d4d3f883d0ab94420695c76deb2c7552" +
		"cf5d656f40c34f5c46e8bb0e29fcdb4c")
	aead, err := GOST.aead(key)
	if err != nil {
		t.Fatal(err)
	}
	if got := aead.Seal(nil, nonce, plaintext, aad); !bytes.Equal(got, want) {
		t.Fatalf("RFC 9058 A.1.1 mismatch: %x", got)
	}
}
