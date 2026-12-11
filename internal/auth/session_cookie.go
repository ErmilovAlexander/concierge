package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"time"

	"example.com/secret-manager/internal/manager"
)

const (
	browserSessionPrefix = "v1."
	maxBrowserPrincipal  = 512
	browserExpiryBytes   = 8
)

func newSessionCipher(secret, context string) (cipher.AEAD, error) {
	if secret == "" {
		return nil, nil
	}
	key, err := hkdf.Key(sha256.New, []byte(secret), nil, "secret-manager/browser-session/v1\x00"+context, 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func encodeBrowserSession(aead cipher.AEAD, who manager.Identity, expires time.Time) string {
	if aead == nil || aead.NonceSize() != 0 || who.Namespace != "" ||
		!validBrowserPrincipal(who.Principal) || expires.Unix() <= time.Now().Unix() {
		return ""
	}
	payload := binary.BigEndian.AppendUint64(make([]byte, 0, browserExpiryBytes+len(who.Principal)), uint64(expires.Unix()))
	payload = append(payload, who.Principal...)
	defer clear(payload)
	return browserSessionPrefix + base64.RawURLEncoding.EncodeToString(aead.Seal(nil, nil, payload, []byte(browserSessionPrefix)))
}

func decodeBrowserSession(aead cipher.AEAD, cookie string) (manager.Identity, error) {
	raw, ok := strings.CutPrefix(cookie, browserSessionPrefix)
	if !ok || aead == nil || aead.NonceSize() != 0 ||
		len(raw) > base64.RawURLEncoding.EncodedLen(browserExpiryBytes+maxBrowserPrincipal+aead.Overhead()) {
		return manager.Identity{}, denied()
	}
	ciphertext, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil {
		return manager.Identity{}, denied()
	}
	payload, err := aead.Open(nil, nil, ciphertext, []byte(browserSessionPrefix))
	if err != nil || len(payload) < browserExpiryBytes {
		return manager.Identity{}, denied()
	}
	defer clear(payload)
	principal := string(payload[browserExpiryBytes:])
	if int64(binary.BigEndian.Uint64(payload)) <= time.Now().Unix() || !validBrowserPrincipal(principal) {
		return manager.Identity{}, denied()
	}
	return manager.Identity{Principal: principal}, nil
}

func validBrowserPrincipal(principal string) bool {
	return len(principal) <= maxBrowserPrincipal && strings.HasPrefix(principal, "oidc:") && manager.ValidPrincipal(principal)
}
