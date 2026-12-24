package auth

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type Admission struct {
	allowed []netip.Prefix
	trusted []netip.Prefix
	perIP   *quota
	perUser *quota
}

func NewAdmission(allowed, trusted string, perIP, perUser, burst int) (*Admission, error) {
	allowlist, err := parseNetworks(allowed)
	if err != nil {
		return nil, errors.New("invalid API source allowlist")
	}
	proxies, err := parseNetworks(trusted)
	if err != nil {
		return nil, errors.New("invalid trusted proxy networks")
	}
	if perIP < 0 || perIP > 100000 || perUser < 0 || perUser > 100000 || burst < 1 || burst > 100000 {
		return nil, errors.New("invalid API rate or burst")
	}
	return &Admission{allowed: allowlist, trusted: proxies, perIP: newQuota(perIP, burst), perUser: newQuota(perUser, burst)}, nil
}

func parseNetworks(raw string) ([]netip.Prefix, error) {
	if raw == "" {
		return nil, nil
	}
	var result []netip.Prefix
	for _, value := range strings.Split(raw, ",") {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
		if err != nil || prefix.Addr().Is4In6() {
			return nil, errors.New("expected a canonical IPv4 or IPv6 CIDR")
		}
		result = append(result, prefix.Masked())
	}
	return result, nil
}

func containsAddress(prefixes []netip.Prefix, address netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func (a *Admission) clientAddress(r *http.Request) (netip.Addr, error) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, err
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, err
	}
	peer = peer.WithZone("").Unmap()
	if !containsAddress(a.trusted, peer) {
		return peer, nil
	}
	forwarded := strings.Join(r.Header.Values("X-Forwarded-For"), ",")
	if len(forwarded) > 1024 || forwarded == "" {
		return netip.Addr{}, errors.New("missing or oversized client chain")
	}
	chain := strings.Split(forwarded, ",")
	if len(chain) > 16 {
		return netip.Addr{}, errors.New("client chain too long")
	}
	for index := len(chain) - 1; index >= 0; index-- {
		address, err := netip.ParseAddr(strings.TrimSpace(chain[index]))
		if err != nil || address.Zone() != "" {
			return netip.Addr{}, errors.New("invalid client chain")
		}
		address = address.Unmap()
		if !containsAddress(a.trusted, address) {
			return address, nil
		}
	}
	return netip.Addr{}, errors.New("client chain contains only trusted proxies")
}

func (a *Admission) Request(r *http.Request) error {
	if a.perIP == nil && len(a.allowed) == 0 {
		return nil
	}
	client, err := a.clientAddress(r)
	if err != nil || (len(a.allowed) != 0 && !containsAddress(a.allowed, client)) {
		return status.Error(codes.PermissionDenied, "API source address denied")
	}
	if !a.perIP.allow(client.String(), time.Now()) {
		return status.Error(codes.ResourceExhausted, "API source rate exceeded")
	}
	return nil
}

func (a *Admission) Identity(identity string) error {
	if !a.perUser.allow(identity, time.Now()) {
		return status.Error(codes.ResourceExhausted, "API identity rate exceeded")
	}
	return nil
}

func RejectRequest(w http.ResponseWriter, grpcRequest bool, err error) {
	code := status.Code(err)
	if grpcRequest {
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Grpc-Status", strconv.Itoa(int(code)))
		w.WriteHeader(http.StatusOK)
		return
	}
	if code == codes.ResourceExhausted {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "request rate exceeded", http.StatusTooManyRequests)
		return
	}
	http.Error(w, "API source address denied", http.StatusForbidden)
}

type bucket struct {
	last   time.Time
	tokens float64
}

type quota struct {
	mu       sync.Mutex
	entries  map[string]bucket
	overflow bucket
	prunedAt time.Time
	rate     float64
	burst    float64
}

const maxQuotaEntries = 8192

func newQuota(rate, burst int) *quota {
	if rate == 0 {
		return nil
	}
	return &quota{entries: map[string]bucket{}, rate: float64(rate), burst: float64(burst)}
}

func (q *quota) allow(key string, now time.Time) bool {
	if q == nil {
		return true
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if now.Sub(q.prunedAt) >= time.Minute {
		// Do not reset a bucket before its credit would have fully recovered.
		idle := max(time.Minute, time.Duration(q.burst/q.rate*float64(time.Second)))
		for key, item := range q.entries {
			if now.Sub(item.last) >= idle {
				delete(q.entries, key)
			}
		}
		q.prunedAt = now
	}
	item, exists := q.entries[key]
	if !exists && len(q.entries) >= maxQuotaEntries {
		var allowed bool
		q.overflow, allowed = q.take(q.overflow, now)
		return allowed
	}
	item, allowed := q.take(item, now)
	q.entries[key] = item
	return allowed
}

func (q *quota) take(item bucket, now time.Time) (bucket, bool) {
	if item.last.IsZero() {
		item.tokens = q.burst
	} else {
		item.tokens = min(q.burst, item.tokens+now.Sub(item.last).Seconds()*q.rate)
	}
	item.last = now
	allowed := item.tokens >= 1
	if allowed {
		item.tokens--
	}
	return item, allowed
}
