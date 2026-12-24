package provider

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"example.com/secret-manager/internal/manager"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const serviceCredentialBodyLimit = 128 << 10

var serviceCredentialKey = regexp.MustCompile(`^[A-Za-z0-9._-]{1,253}$`)

type serviceProviderConfig struct {
	Name      string `json:"name"`
	Endpoint  string `json:"endpoint"`
	Token     string `json:"token"`
	Renewable bool   `json:"renewable"`
}

type serviceProvider struct {
	config serviceProviderConfig
	client *http.Client
}

type renewableServiceProvider struct{ *serviceProvider }

func LoadServiceEngines(file, ca string) (map[string]*externalEngine, error) {
	var configs []serviceProviderConfig
	if err := readEngineConfig(file, &configs); err != nil {
		return nil, err
	}
	roots, err := engineRoots(ca)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 8 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	providers := make(map[string]*externalEngine, len(configs))
	for _, config := range configs {
		u, err := url.Parse(config.Endpoint)
		if !manager.ValidName(config.Name) || providers[config.Name] != nil || err != nil || u.Scheme != "https" ||
			u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(config.Token, " \t\r\n") {
			return nil, errors.New("service engine requires a unique name, HTTPS endpoint and optional bearer token")
		}
		config.Endpoint = strings.TrimRight(u.String(), "/")
		provider := &serviceProvider{config: config, client: client}
		var backend externalCredentialBackend = provider
		if config.Renewable {
			backend = renewableServiceProvider{provider}
		}
		providers[config.Name] = &externalEngine{backend: backend, destination: credentialDestination("service", config.Name, config.Endpoint)}
	}
	return providers, nil
}

type serviceLeaseReply struct {
	Credentials map[string]string `json:"credentials"`
	ExpiresAt   time.Time         `json:"expiresAt"`
}

func (s *serviceProvider) call(ctx context.Context, action string, id uuid.UUID, ttl int) (serviceLeaseReply, error) {
	var body struct {
		LeaseID  string     `json:"leaseId"`
		Service  string     `json:"service"`
		TTL      int        `json:"ttlSeconds,omitempty"`
		NotAfter *time.Time `json:"notAfter,omitempty"`
	}
	body.LeaseID, body.Service, body.TTL = id.String(), s.config.Name, ttl
	if ttl != 0 {
		deadline := time.Now().UTC().Truncate(time.Second).Add(time.Duration(ttl) * time.Second)
		body.NotAfter = &deadline
	}
	data, err := json.Marshal(body)
	if err != nil {
		return serviceLeaseReply{}, serviceProviderUnavailable()
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, s.config.Endpoint+"/"+action, bytes.NewReader(data))
	if err != nil {
		return serviceLeaseReply{}, serviceProviderUnavailable()
	}
	request.Header.Set("Content-Type", "application/json")
	if s.config.Token != "" {
		request.Header.Set("Authorization", "Bearer "+s.config.Token)
	}
	response, err := s.client.Do(request)
	if err != nil {
		return serviceLeaseReply{}, serviceProviderUnavailable()
	}
	defer response.Body.Close()
	if action == "revoke" && (response.StatusCode == http.StatusNotFound || response.StatusCode == http.StatusNoContent || response.StatusCode == http.StatusOK) {
		return serviceLeaseReply{}, nil
	}
	if action == "renew" && response.StatusCode == http.StatusNotFound {
		return serviceLeaseReply{}, status.Error(codes.NotFound, "external service lease not found")
	}
	if response.StatusCode != http.StatusOK && (action != "issue" || response.StatusCode != http.StatusCreated) {
		return serviceLeaseReply{}, serviceProviderUnavailable()
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, serviceCredentialBodyLimit+1))
	defer clear(raw)
	if err != nil || len(raw) > serviceCredentialBodyLimit {
		return serviceLeaseReply{}, serviceProviderUnavailable()
	}
	var result serviceLeaseReply
	input := json.NewDecoder(bytes.NewReader(raw))
	input.DisallowUnknownFields()
	if input.Decode(&result) != nil || !errors.Is(input.Decode(new(any)), io.EOF) ||
		body.NotAfter == nil || result.ExpiresAt.After(*body.NotAfter) || !result.ExpiresAt.After(time.Now()) {
		return serviceLeaseReply{}, serviceProviderUnavailable()
	}
	if action == "issue" && len(result.Credentials) == 0 {
		return serviceLeaseReply{}, serviceProviderUnavailable()
	}
	for name := range result.Credentials {
		if !serviceCredentialKey.MatchString(name) || name == "_raw" {
			return serviceLeaseReply{}, serviceProviderUnavailable()
		}
	}
	return result, nil
}

func serviceProviderUnavailable() error {
	return status.Error(codes.Unavailable, "credential provider unavailable or returned an invalid response")
}

func (s *serviceProvider) issue(ctx context.Context, id uuid.UUID, ttl int) (externalCredential, error) {
	result, err := s.call(ctx, "issue", id, ttl)
	if err != nil {
		// A failed response can follow a successfully created credential.
		cleanup, done := context.WithTimeout(context.WithoutCancel(ctx), 4*time.Second)
		defer done()
		_ = s.revoke(cleanup, id)
		return externalCredential{}, err
	}
	return externalCredential{Data: result.Credentials, ExpiresAt: result.ExpiresAt}, nil
}

func (s *serviceProvider) revoke(ctx context.Context, id uuid.UUID) error {
	_, err := s.call(ctx, "revoke", id, 0)
	return err
}

func (s renewableServiceProvider) renew(ctx context.Context, id uuid.UUID, ttl int) (time.Time, error) {
	result, err := s.call(ctx, "renew", id, ttl)
	return result.ExpiresAt, err
}
