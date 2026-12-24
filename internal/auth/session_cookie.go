package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strings"
	"time"

	"example.com/secret-manager/internal/manager"
)

const (
	browserSessionPrefix = "v1."
	groupSessionPrefix   = "v2."
	maxBrowserPrincipal  = 512
	browserExpiryBytes   = 8
	maxGroupPayload      = 2700 // Keep the encoded session within typical cookie limits.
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
	if len(who.Groups) != 0 {
		if limit := time.Now().Add(5 * time.Minute); expires.After(limit) {
			expires = limit
		}
		payload, err := json.Marshal(groupSession{Principal: who.Principal, Groups: who.Groups, Expires: expires.Unix()})
		defer clear(payload)
		if err != nil || len(payload) > maxGroupPayload {
			return ""
		}
		return groupSessionPrefix + base64.RawURLEncoding.EncodeToString(aead.Seal(nil, nil, payload, []byte(groupSessionPrefix)))
	}
	payload := binary.BigEndian.AppendUint64(make([]byte, 0, browserExpiryBytes+len(who.Principal)), uint64(expires.Unix()))
	payload = append(payload, who.Principal...)
	defer clear(payload)
	return browserSessionPrefix + base64.RawURLEncoding.EncodeToString(aead.Seal(nil, nil, payload, []byte(browserSessionPrefix)))
}

func decodeBrowserSession(aead cipher.AEAD, cookie string) (manager.Identity, error) {
	if raw, ok := strings.CutPrefix(cookie, groupSessionPrefix); ok {
		return decodeGroupSession(aead, raw)
	}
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

type groupSession struct {
	Principal string   `json:"p"`
	Groups    []string `json:"g"`
	Expires   int64    `json:"e"`
}

func decodeGroupSession(aead cipher.AEAD, raw string) (manager.Identity, error) {
	if aead == nil || aead.NonceSize() != 0 || len(raw) > base64.RawURLEncoding.EncodedLen(maxGroupPayload+aead.Overhead()) {
		return manager.Identity{}, denied()
	}
	ciphertext, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil {
		return manager.Identity{}, denied()
	}
	payload, err := aead.Open(nil, nil, ciphertext, []byte(groupSessionPrefix))
	defer clear(payload)
	var session groupSession
	if err != nil || json.Unmarshal(payload, &session) != nil || session.Expires <= time.Now().Unix() ||
		!validBrowserPrincipal(session.Principal) || len(session.Groups) == 0 || len(session.Groups) > 32 {
		return manager.Identity{}, denied()
	}
	return manager.Identity{Principal: session.Principal, Groups: session.Groups}, nil
}

func validBrowserPrincipal(principal string) bool {
	return len(principal) <= maxBrowserPrincipal && strings.HasPrefix(principal, "oidc:") && manager.ValidPrincipal(principal)
}
