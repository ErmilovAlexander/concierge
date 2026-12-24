package auth

import (
	"net/http/httptest"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestAdmissionTrustedProxyAndIndependentQuotas(t *testing.T) {
	a, err := NewAdmission("192.0.2.0/24", "198.51.100.0/24", 1, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "https://manager.example.org/", nil)
	r.RemoteAddr = "203.0.113.30:1010"
	r.Header.Set("X-Forwarded-For", "192.0.2.9")
	if err := a.Request(r); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("untrusted peer supplied an allowed source: %v", err)
	}
	r.RemoteAddr = "198.51.100.10:1010"
	r.Header.Set("X-Forwarded-For", "192.0.2.9, 203.0.113.30, 198.51.100.20")
	if err := a.Request(r); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("trusted proxy chain accepted a forged leftmost address: %v", err)
	}
	r.Header.Set("X-Forwarded-For", "198.51.100.20")
	if err := a.Request(r); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("chain omitted a real client: %v", err)
	}
	r.Header.Set("X-Forwarded-For", "192.0.2.9, 198.51.100.20")
	if err := a.Request(r); err != nil {
		t.Fatal(err)
	}
	if err := a.Request(r); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("expected source rate limit: %v", err)
	}
	if err := a.Identity("oidc:engineer"); err != nil {
		t.Fatal(err)
	}
	if err := a.Identity("oidc:engineer"); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("expected principal rate limit: %v", err)
	}
	if err := a.Identity("oidc:another"); err != nil {
		t.Fatal(err)
	}
}

func TestAdmissionBoundedIdentityTable(t *testing.T) {
	q := newQuota(1, 1)
	now := time.Now()
	for i := 0; i < maxQuotaEntries; i++ {
		if !q.allow(string(rune(i)), now) {
			t.Fatalf("fresh bucket %d rejected", i)
		}
	}
	if !q.allow("overflow-one", now) || q.allow("overflow-two", now) || len(q.entries) != maxQuotaEntries {
		t.Fatal("overflow entries must share a bounded bucket")
	}
	if !q.allow("after-idle", now.Add(time.Minute)) || len(q.entries) != 1 {
		t.Fatal("idle buckets were not dropped after refilling")
	}
}
