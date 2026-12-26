package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
)

type apiClient struct {
	http      *http.Client
	origin    string
	tokenFile string
	source    *workloadapi.X509Source
}

func newAPI(ctx context.Context, authenticated bool) (*apiClient, error) {
	origin, err := url.Parse(os.Getenv("CONCIERGE_ORIGIN"))
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil ||
		origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" || (origin.Path != "" && origin.Path != "/") {
		return nil, errors.New("CONCIERGE_ORIGIN must be an HTTPS origin")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	client := &apiClient{origin: strings.TrimRight(origin.String(), "/"),
		http: &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	socket, serverID := os.Getenv("CONCIERGE_SPIFFE_SOCKET"), os.Getenv("CONCIERGE_SPIFFE_SERVER_ID")
	if socket != "" || serverID != "" {
		id, err := spiffeid.FromString(serverID)
		if err != nil || !strings.HasPrefix(socket, "unix:///") || os.Getenv("CONCIERGE_TOKEN_FILE") != "" || os.Getenv("CONCIERGE_CA") != "" {
			return nil, errors.New("SPIFFE requires a Unix Workload API socket and server ID, with exclusive TLS authentication settings")
		}
		startup, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		client.source, err = workloadapi.NewX509Source(startup, workloadapi.WithClientOptions(workloadapi.WithAddr(socket)))
		if err != nil {
			return nil, errors.New("SPIFFE Workload API unavailable")
		}
		transport.TLSClientConfig = tlsconfig.MTLSClientConfig(client.source, client.source, tlsconfig.AuthorizeID(id))
		transport.Proxy = nil
		return client, nil
	}
	if file := os.Getenv("CONCIERGE_CA"); file != "" {
		certificate, err := os.ReadFile(file)
		roots := x509.NewCertPool()
		if err != nil || !roots.AppendCertsFromPEM(certificate) {
			return nil, errors.New("CONCIERGE_CA must contain a PEM certificate bundle")
		}
		transport.TLSClientConfig.RootCAs = roots
	}
	if authenticated {
		client.tokenFile = os.Getenv("CONCIERGE_TOKEN_FILE")
		if client.tokenFile == "" {
			return nil, errors.New("CONCIERGE_TOKEN_FILE is required for authenticated commands")
		}
	}
	return client, nil
}

func (c *apiClient) close() {
	c.http.CloseIdleConnections()
	if c.source != nil {
		_ = c.source.Close()
	}
}

func (c *apiClient) request(ctx context.Context, method, route string, body []byte) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, method, c.origin+route, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("invalid API request")
	}
	if c.tokenFile != "" {
		token, err := bearerFromFile(c.tokenFile)
		if err != nil {
			return nil, err
		}
		request.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := c.http.Do(request)
	if err != nil {
		return nil, fmt.Errorf("API request failed: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("API returned HTTP %d", response.StatusCode)
	}
	const limit = 8 << 20
	payload, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || len(payload) > limit {
		clear(payload)
		return nil, errors.New("could not read API response")
	}
	return payload, nil
}

func bearerFromFile(path string) (string, error) {
	file, err := os.Open(path)
	invalid := errors.New("CONCIERGE_TOKEN_FILE must contain a bearer token")
	if err != nil {
		return "", invalid
	}
	defer file.Close()
	const maxTokenSize = 16 << 10
	raw, err := io.ReadAll(io.LimitReader(file, maxTokenSize+3))
	defer clear(raw)
	token := strings.TrimSpace(string(raw))
	if err != nil || len(raw) > maxTokenSize+2 || len(token) == 0 || len(token) > maxTokenSize || strings.ContainsAny(token, "\r\n\t ") {
		return "", invalid
	}
	return token, nil
}
