package auth

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"example.com/secret-manager/internal/manager"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

type Auth struct {
	OIDC        *OIDC
	Kube        *Kubernetes
	TrustDomain string
	Admission   *Admission
	AuditReject func(context.Context, string, error)
}

func (a *Auth) checkIdentity(ctx context.Context, channel string, identity manager.Identity, err error) error {
	if err == nil && a.Admission != nil {
		err = a.Admission.Identity(identity.Principal)
	}
	if err != nil && a.AuditReject != nil {
		a.AuditReject(manager.WithIdentity(ctx, identity), channel, err)
	}
	return err
}

func (a *Auth) VaultReview(ctx context.Context, token string) (manager.Identity, error) {
	identity, err := a.Kube.ReviewToken(ctx, token)
	return identity, a.checkIdentity(ctx, "vault", identity, err)
}

type Kubernetes struct {
	client            *http.Client
	endpoint          string
	namespaceEndpoint string
	apiOrigin         string
	token             string
	Audience          string
}

func InCluster(audience string) (*Kubernetes, error) {
	const serviceAccount = "/var/run/secrets/kubernetes.io/serviceaccount/"
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, errors.New("Kubernetes API address missing")
	}
	ca, err := os.ReadFile(serviceAccount + "ca.crt")
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid Kubernetes API CA")
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	address := "https://" + net.JoinHostPort(host, port)
	return &Kubernetes{client: client, endpoint: address + "/apis/authentication.k8s.io/v1/tokenreviews", apiOrigin: address,
		namespaceEndpoint: address + "/api/v1/namespaces", token: serviceAccount + "token", Audience: audience}, nil
}

type reviewSpec struct {
	Token     string   `json:"token"`
	Audiences []string `json:"audiences"`
}

type reviewRequest struct {
	APIVersion string     `json:"apiVersion"`
	Kind       string     `json:"kind"`
	Spec       reviewSpec `json:"spec"`
}

type reviewResponse struct {
	Status struct {
		Authenticated bool     `json:"authenticated"`
		Audiences     []string `json:"audiences"`
		User          struct {
			Username string `json:"username"`
		} `json:"user"`
	} `json:"status"`
}

func (k *Kubernetes) identity(ctx context.Context, token string) (manager.Identity, error) {
	serviceAccount, err := os.ReadFile(k.token)
	if err != nil {
		return manager.Identity{}, unavailable()
	}
	defer clear(serviceAccount)
	body, err := json.Marshal(reviewRequest{"authentication.k8s.io/v1", "TokenReview", reviewSpec{token, []string{k.Audience}}})
	if err != nil {
		return manager.Identity{}, unavailable()
	}
	defer clear(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, k.endpoint, bytes.NewReader(body))
	if err != nil {
		return manager.Identity{}, unavailable()
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(serviceAccount)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := k.client.Do(req)
	if err != nil {
		return manager.Identity{}, unavailable()
	}
	defer resp.Body.Close()
	var review reviewResponse
	if resp.StatusCode != http.StatusCreated ||
		json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&review) != nil {
		return manager.Identity{}, unavailable()
	}
	const prefix = "system:serviceaccount:"
	name, account, ok := strings.Cut(strings.TrimPrefix(review.Status.User.Username, prefix), ":")
	if !review.Status.Authenticated || !slices.Contains(review.Status.Audiences, k.Audience) ||
		!strings.HasPrefix(review.Status.User.Username, prefix) || !ok || !manager.ValidName(name) || !manager.ValidName(account) {
		return manager.Identity{}, denied()
	}
	return manager.Identity{Principal: "k8s:" + name + ":" + account, Namespace: name}, nil
}

func (k *Kubernetes) ReviewToken(ctx context.Context, token string) (manager.Identity, error) {
	if k.Audience == "" || token == "" || len(token) > 16<<10 ||
		strings.ContainsAny(token, " \t\r\n") || issuer(token) == "" {
		return manager.Identity{}, denied()
	}
	return k.identity(ctx, token)
}

func (a *Auth) spiffe(state *tls.ConnectionState) (manager.Identity, error) {
	if state == nil || len(state.PeerCertificates) == 0 || a.TrustDomain == "" {
		return manager.Identity{}, denied()
	}
	// The separate SPIFFE listener verifies X.509-SVID chains before dispatch.
	cert := state.PeerCertificates[0]
	if len(cert.URIs) != 1 {
		return manager.Identity{}, denied()
	}
	uri := cert.URIs[0]
	path := strings.Split(uri.Path, "/")
	if uri.Scheme != "spiffe" || uri.Host != a.TrustDomain || len(path) != 5 ||
		path[1] != "ns" || path[3] != "sa" || !manager.ValidName(path[2]) || !manager.ValidName(path[4]) {
		return manager.Identity{}, denied()
	}
	return manager.Identity{Principal: uri.String(), Namespace: path[2]}, nil
}

func issuer(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Issuer string `json:"iss"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return ""
	}
	return claims.Issuer
}

func (a *Auth) bearer(ctx context.Context, header string) (manager.Identity, error) {
	token, found := strings.CutPrefix(header, "Bearer ")
	if !found || len(token) > 16<<10 || token == "" || strings.ContainsAny(token, " \t\r\n") {
		return manager.Identity{}, denied()
	}
	iss := issuer(token)
	if a.OIDC != nil && iss == a.OIDC.issuer {
		return a.OIDC.identity(ctx, token)
	}
	if a.Kube != nil && a.Kube.Audience != "" && iss != "" {
		return a.Kube.identity(ctx, token)
	}
	return manager.Identity{}, denied()
}

func denied() error      { return status.Error(codes.Unauthenticated, "credential missing or invalid") }
func unavailable() error { return status.Error(codes.Unavailable, "identity provider unavailable") }

func (a *Auth) Interceptor(spiffe bool) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		if info.FullMethod == "/manager.v1.Manager/Status" {
			return next(ctx, req)
		}
		var user manager.Identity
		var err error
		auth := metadata.ValueFromIncomingContext(ctx, "authorization")
		switch {
		case len(auth) == 1 && !spiffe:
			user, err = a.bearer(ctx, auth[0])
		case len(auth) == 0 && spiffe:
			connection, ok := peer.FromContext(ctx)
			if !ok {
				err = denied()
				break
			}
			tlsInfo, ok := connection.AuthInfo.(credentials.TLSInfo)
			if !ok {
				err = denied()
				break
			}
			user, err = a.spiffe(&tlsInfo.State)
		default:
			err = denied()
		}
		if err := a.checkIdentity(ctx, "grpc", user, err); err != nil {
			return nil, err
		}
		return next(manager.WithIdentity(ctx, user), req)
	}
}

func (a *Auth) HTTP(next http.Handler, spiffe bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path == "/v1/system" && r.Method == http.MethodGet {
			next.ServeHTTP(w, r)
			return
		}
		var user manager.Identity
		var err error
		headers := r.Header.Values("Authorization")
		switch {
		case spiffe && len(headers) == 0:
			user, err = a.spiffe(r.TLS)
		case !spiffe && len(headers) == 1:
			user, err = a.bearer(r.Context(), headers[0])
		case !spiffe && len(headers) == 0 && a.OIDC != nil && !strings.HasPrefix(r.URL.Path, "/eso/"):
			user, err = a.OIDC.session(r)
		default:
			err = denied()
		}
		if err := a.checkIdentity(r.Context(), "http", user, err); err != nil {
			w.Header().Set("Content-Type", "application/json")
			code := http.StatusUnauthorized
			if status.Code(err) == codes.PermissionDenied {
				code = http.StatusForbidden
			} else if status.Code(err) == codes.Unavailable {
				code = http.StatusServiceUnavailable
			} else if status.Code(err) == codes.ResourceExhausted {
				code = http.StatusTooManyRequests
				w.Header().Set("Retry-After", "1")
			}
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(map[string]any{"code": status.Code(err), "message": status.Convert(err).Message()})
			return
		}
		next.ServeHTTP(w, r.WithContext(manager.WithIdentity(r.Context(), user)))
	})
}
