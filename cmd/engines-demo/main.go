// engines-demo exercises a project using the identity of a Kubernetes workload.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type demo struct {
	client    *http.Client
	origin    string
	token     string
	db        *pgx.ConnConfig
	certRoots *x509.CertPool
}

func pool(file string) (*x509.CertPool, error) {
	raw, err := os.ReadFile(file)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(raw) {
		return nil, errors.New("configured CA unavailable")
	}
	return roots, nil
}

func configuration() (demo, error) {
	host, err := url.Parse(os.Getenv("CONCIERGE_URL"))
	project, idErr := uuid.Parse(os.Getenv("PROJECT_ID"))
	if err != nil || idErr != nil || host.Scheme != "https" || host.Host == "" ||
		host.User != nil || host.RawQuery != "" || host.Fragment != "" || strings.Trim(host.Path, "/") != "" {
		return demo{}, errors.New("invalid Concierge URL or project UUID")
	}
	roots, err := pool(os.Getenv("CONCIERGE_CA"))
	if err != nil {
		return demo{}, err
	}
	certRoots, err := pool(os.Getenv("CERTIFICATE_CA"))
	if err != nil {
		return demo{}, err
	}
	raw, err := os.ReadFile(os.Getenv("CONCIERGE_TOKEN_FILE"))
	if err != nil {
		return demo{}, errors.New("ServiceAccount token unavailable")
	}
	defer clear(raw)
	db, err := pgx.ParseConfig(os.Getenv("APP_DATABASE_URL"))
	if err != nil || db.TLSConfig == nil || db.TLSConfig.InsecureSkipVerify || len(db.Fallbacks) != 0 {
		return demo{}, errors.New("demo PostgreSQL requires verified TLS")
	}
	return demo{
		client: &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		origin: strings.TrimRight(host.String(), "/") + "/v1/projects/" + project.String(),
		token:  strings.TrimSpace(string(raw)), db: db, certRoots: certRoots,
	}, nil
}

func (d demo) call(ctx context.Context, method, path string, body any, result any, expected int) error {
	var data []byte
	if body != nil {
		var err error
		data, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, d.origin+path, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+d.token)
	req.Header.Set("Content-Type", "application/json")
	reply, err := d.client.Do(req)
	if err != nil {
		return errors.New("Concierge request failed")
	}
	defer reply.Body.Close()
	if reply.StatusCode != expected {
		return fmt.Errorf("%s %s returned HTTP %d, expected %d", method, path, reply.StatusCode, expected)
	}
	if result == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(reply.Body, 65536)).Decode(result)
}

type lease struct {
	ID        string    `json:"id"`
	Username  string    `json:"username"`
	Password  string    `json:"password"`
	ExpiresAt time.Time `json:"expiresAt"`
}

func (d demo) connect(ctx context.Context, item lease) (*pgx.Conn, error) {
	cfg := d.db.Copy()
	cfg.User, cfg.Password = item.Username, item.Password
	return pgx.ConnectConfig(ctx, cfg)
}

func (d demo) exercise(ctx context.Context) error {
	const root = "/database/leases"
	var static struct{ Value []byte }
	if err := d.call(ctx, "GET", "/secrets/demo-visible/value", nil, &static, 200); err != nil {
		return err
	}
	clear(static.Value)
	if err := d.call(ctx, "GET", "/secrets/demo-private/value", nil, nil, 403); err != nil {
		return err
	}
	log.Print("KV: allowed path readable; private path denied")
	var item lease
	if err := d.call(ctx, "POST", root, map[string]int{"ttlSeconds": 60}, &item, 200); err != nil {
		return err
	}
	path := root + "/" + item.ID
	revoked := false
	defer func() {
		if revoked {
			return
		}
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = d.call(cleanup, "DELETE", path, nil, nil, 204)
	}()
	conn, err := d.connect(ctx, item)
	if err != nil {
		return errors.New("issued PostgreSQL login failed")
	}
	defer conn.Close(context.Background())
	var value int
	if err := conn.QueryRow(ctx, "SELECT value FROM rotation_probe WHERE id=1").Scan(&value); err != nil || value != 1 {
		return errors.New("issued PostgreSQL login cannot read the application table")
	}
	var renewed lease
	if err := d.call(ctx, "POST", path+"/renew", map[string]int{"ttlSeconds": 120}, &renewed, 200); err != nil {
		return err
	}
	if !renewed.ExpiresAt.After(item.ExpiresAt) {
		return errors.New("renewal did not extend the expiration")
	}
	if err := d.call(ctx, "DELETE", path, nil, nil, 204); err != nil {
		return err
	}
	revoked = true
	if next, err := d.connect(ctx, item); err == nil {
		_ = next.Close(ctx)
		return errors.New("revoked login accepted a new connection")
	} else {
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || (pg.Code != "28000" && pg.Code != "28P01") {
			return errors.New("PostgreSQL did not confirm revocation")
		}
	}
	for deadline := time.Now().Add(20 * time.Second); ; {
		if err := conn.Ping(ctx); err != nil {
			break
		}
		if time.Now().After(deadline) {
			return errors.New("revoked session was not terminated")
		}
		time.Sleep(time.Second)
	}
	log.Print("PostgreSQL: issued, connected, renewed and revoked; prior connection closed")

	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	defer clear(key)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return err
	}
	var material struct{ Certificate string }
	if err := d.call(ctx, "POST", "/pki/client", map[string]any{
		"csr": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})), "ttlSeconds": 300,
	}, &material, 200); err != nil {
		return err
	}
	block, _ := pem.Decode([]byte(material.Certificate))
	if block == nil {
		return errors.New("invalid certificate PEM")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	if _, err := certificate.Verify(x509.VerifyOptions{Roots: d.certRoots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return err
	}
	if len(certificate.URIs) != 1 || !strings.HasSuffix(certificate.URIs[0].String(), ":engines-demo") {
		return errors.New("certificate does not identify the demo ServiceAccount")
	}
	log.Print("PKI: client certificate verified against the configured CA")
	return nil
}

func main() {
	d, err := configuration()
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := d.exercise(ctx); err != nil {
		log.Fatal(err)
	}
}
