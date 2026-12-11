package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/google/uuid"
	"github.com/tarantool/go-gostcrypto/kuznyechik"
	"github.com/tarantool/go-gostcrypto/mgm"
)

const KeySize = 32

type Suite string

const (
	AES  Suite = "aes-256-gcm"
	GOST Suite = "kuznyechik-mgm"
)

func ParseSuite(s string) (Suite, error) {
	switch Suite(s) {
	case AES, GOST:
		return Suite(s), nil
	default:
		return "", errors.New("unknown encryption suite")
	}
}

func RandomKey() []byte {
	key := make([]byte, KeySize)
	rand.Read(key)
	return key
}

func Verifier(installation uuid.UUID, key []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("secret-manager/kek-check/v1\x00"))
	h.Write(installation[:])
	h.Write(key)
	return [32]byte(h.Sum(nil))
}

func ShareHash(installation uuid.UUID, share []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("secret-manager/share/v1\x00"))
	h.Write(installation[:])
	h.Write(share)
	return [32]byte(h.Sum(nil))
}

func associatedData(purpose byte, project, secret uuid.UUID, version uint64) []byte {
	data := append([]byte("secret-manager/envelope/v1\x00"), purpose)
	data = append(data, project[:]...)
	data = append(data, secret[:]...)
	return binary.BigEndian.AppendUint64(data, version)
}

func (suite Suite) aead(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, errors.New("invalid AES-256 key length")
	}
	if suite == GOST {
		return mgm.NewMGM(kuznyechik.NewCipherCT(key), 16)
	}
	if suite != AES {
		return nil, errors.New("unknown encryption suite")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func (suite Suite) wrapCipher(kek []byte) (cipher.AEAD, error) {
	if suite == GOST {
		key, err := hkdf.Key(sha256.New, kek, nil, "secret-manager/kuznyechik-mgm/wrap/v1", KeySize)
		if err != nil {
			return nil, err
		}
		defer clear(key)
		return suite.aead(key)
	}
	return suite.aead(kek)
}

func encryptAEAD(a cipher.AEAD, value, aad []byte) []byte {
	if a.NonceSize() == 0 {
		return a.Seal(nil, nil, value, aad)
	}
	nonce := make([]byte, a.NonceSize())
	rand.Read(nonce)
	nonce[0] &= 0x7f // RFC 9058 ICN reserves the most significant bit.
	return a.Seal(nonce, nonce, value, aad)
}

func decryptAEAD(a cipher.AEAD, data, aad []byte) ([]byte, error) {
	n := a.NonceSize()
	if len(data) < n+a.Overhead() || (n > 0 && data[0]&0x80 != 0) {
		return nil, errors.New("invalid envelope")
	}
	return a.Open(nil, data[:n], data[n:], aad)
}

func (suite Suite) Encrypt(kek, value []byte, project, secret uuid.UUID, version uint64) (encrypted, wrapped []byte, err error) {
	dek := RandomKey()
	defer clear(dek)
	wrapper, err := suite.wrapCipher(kek)
	if err != nil {
		return nil, nil, err
	}
	dataCipher, err := suite.aead(dek)
	if err != nil {
		return nil, nil, err
	}
	return encryptAEAD(dataCipher, value, associatedData(1, project, secret, version)),
		encryptAEAD(wrapper, dek, associatedData(2, project, secret, version)), nil
}

func (suite Suite) Decrypt(kek, encrypted, wrapped []byte, project, secret uuid.UUID, version uint64) ([]byte, error) {
	wrapper, err := suite.wrapCipher(kek)
	if err != nil {
		return nil, err
	}
	dek, err := decryptAEAD(wrapper, wrapped, associatedData(2, project, secret, version))
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	dataCipher, err := suite.aead(dek)
	if err != nil {
		return nil, err
	}
	return decryptAEAD(dataCipher, encrypted, associatedData(1, project, secret, version))
}
