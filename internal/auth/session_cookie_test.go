package auth

import (
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"example.com/secret-manager/internal/manager"
)

func TestBrowserSessionCookie(t *testing.T) {
	const secret = "high-entropy-client-secret-fixture"
	keys, err := newSessionCipher(secret, "issuer/client")
	if err != nil {
		t.Fatal(err)
	}
	who := manager.Identity{Principal: "oidc:registered-user"}
	expires := time.Now().Add(time.Hour)
	cookie := encodeBrowserSession(keys, who, expires)
	other := encodeBrowserSession(keys, who, expires)
	if cookie == "" || cookie == other {
		t.Fatal("expected distinct authenticated cookies")
	}
	if got, err := decodeBrowserSession(keys, cookie); err != nil || got.Principal != who.Principal || len(got.Groups) != 0 {
		t.Fatalf("cookie round trip failed: %v", err)
	}
	wrongKeys, err := newSessionCipher(secret, "different-issuer/client")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeBrowserSession(wrongKeys, cookie); err == nil {
		t.Fatal("accepted cookie from another issuer context")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(cookie, browserSessionPrefix))
	if err != nil {
		t.Fatal(err)
	}
	raw[0] ^= 0x80
	tampered := browserSessionPrefix + base64.RawURLEncoding.EncodeToString(raw)
	if _, err := decodeBrowserSession(keys, tampered); err == nil {
		t.Fatal("accepted tampered cookie")
	}
	expired := binary.BigEndian.AppendUint64(nil, uint64(time.Now().Add(-time.Hour).Unix()))
	expired = append(expired, who.Principal...)
	closed := keys.Seal(nil, nil, expired, []byte(browserSessionPrefix))
	if _, err := decodeBrowserSession(keys, browserSessionPrefix+base64.RawURLEncoding.EncodeToString(closed)); err == nil {
		t.Fatal("accepted expired cookie")
	}
	if got := encodeBrowserSession(keys, manager.Identity{Principal: "k8s:team:app", Namespace: "team"}, expires); got != "" {
		t.Fatal("issued an OIDC cookie for a Kubernetes credential")
	}
}

func TestBrowserSessionGroupMembership(t *testing.T) {
	keys, err := newSessionCipher("fixture-client-secret", "issuer/client")
	if err != nil {
		t.Fatal(err)
	}
	group, _ := manager.GroupPrincipal("Release Engineering")
	who := manager.Identity{Principal: "oidc:engineer", Groups: []string{group}}
	cookie := encodeBrowserSession(keys, who, time.Now().Add(time.Hour))
	got, err := decodeBrowserSession(keys, cookie)
	if err != nil || got.Principal != who.Principal || len(got.Groups) != 1 || got.Groups[0] != group {
		t.Fatalf("group cookie round trip: %+v / %v", got, err)
	}
}
