package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"example.com/secret-manager/internal/manager"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type ServiceAccountToken struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expiresAt"`
}

func (k *Kubernetes) RequestServiceAccountToken(ctx context.Context, namespace, account, audience string, ttl int) (ServiceAccountToken, error) {
	if !manager.ValidName(namespace) || !manager.ValidName(account) || ttl < 600 || ttl > 3600 || audience == "" {
		return ServiceAccountToken{}, status.Error(codes.InvalidArgument, "invalid Kubernetes token request")
	}
	credential, err := os.ReadFile(k.token)
	if err != nil {
		return ServiceAccountToken{}, unavailable()
	}
	defer clear(credential)
	body, err := json.Marshal(map[string]any{
		"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest",
		"spec": map[string]any{"audiences": []string{audience}, "expirationSeconds": ttl},
	})
	if err != nil {
		return ServiceAccountToken{}, unavailable()
	}
	endpoint := k.apiOrigin + "/api/v1/namespaces/" + namespace + "/serviceaccounts/" + account + "/token"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return ServiceAccountToken{}, unavailable()
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(credential)))
	req.Header.Set("Content-Type", "application/json")
	response, err := k.client.Do(req)
	if err != nil {
		return ServiceAccountToken{}, unavailable()
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusForbidden {
		return ServiceAccountToken{}, status.Error(codes.PermissionDenied, "token issuance is forbidden by Kubernetes RBAC")
	}
	if response.StatusCode != http.StatusCreated {
		return ServiceAccountToken{}, unavailable()
	}
	var result struct {
		Status struct {
			Token     string    `json:"token"`
			ExpiresAt time.Time `json:"expirationTimestamp"`
		} `json:"status"`
	}
	if json.NewDecoder(io.LimitReader(response.Body, 64<<10)).Decode(&result) != nil ||
		result.Status.Token == "" || !result.Status.ExpiresAt.After(time.Now()) {
		return ServiceAccountToken{}, unavailable()
	}
	return ServiceAccountToken{Token: result.Status.Token, ExpiresAt: result.Status.ExpiresAt}, nil
}
