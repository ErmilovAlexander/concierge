package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
)

type AuditExporter struct {
	db          *pgxpool.Pool
	client      *http.Client
	endpoint    string
	token       string
	destination string
	delivery    *prometheus.CounterVec
}

func NewAuditExporter(db *pgxpool.Pool, endpoint, caFile, tokenFile string, registry prometheus.Registerer) (*AuditExporter, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("audit collector requires an HTTPS URL without embedded credentials")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		tlsConfig.RootCAs = x509.NewCertPool()
		if err != nil || !tlsConfig.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errors.New("audit collector CA unavailable")
		}
	}
	var token string
	if tokenFile != "" {
		raw, err := os.ReadFile(tokenFile)
		token = strings.TrimSpace(string(raw))
		clear(raw)
		if err != nil || token == "" || strings.ContainsAny(token, " \t\r\n") {
			return nil, errors.New("audit collector bearer credential unavailable")
		}
	}
	digest := sha256.Sum256([]byte(u.String()))
	result := &AuditExporter{
		db: db, endpoint: u.String(), token: token, destination: hex.EncodeToString(digest[:]),
		client: &http.Client{Timeout: 8 * time.Second,
			Transport:     &http.Transport{TLSClientConfig: tlsConfig},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		delivery: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "secret_manager_audit_delivery_total", Help: "Attempts to deliver CloudEvents to the audit collector by outcome.",
		}, []string{"outcome"}),
	}
	registry.MustRegister(result.delivery)
	return result, nil
}

func (e *AuditExporter) Destination() string { return e.destination }

func (e *AuditExporter) Run(ctx context.Context) {
	defer e.client.CloseIdleConnections()
	for ctx.Err() == nil {
		delivered, err := e.deliverNext(ctx)
		if err == nil && delivered {
			continue
		}
		if err != nil && ctx.Err() == nil {
			e.delivery.WithLabelValues("storage_error").Inc()
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}

func (e *AuditExporter) deliverNext(ctx context.Context) (bool, error) {
	claim := uuid.New()
	var id uuid.UUID
	var event []byte
	var attempts int
	err := e.db.QueryRow(ctx, `WITH next AS (
		SELECT id FROM audit_outbox WHERE destination=$1 AND visible_at<=now()
		ORDER BY visible_at,id LIMIT 1 FOR UPDATE SKIP LOCKED
	) UPDATE audit_outbox o SET claim=$2,visible_at=now()+interval '30 seconds'
		FROM next WHERE next.id=o.id RETURNING o.id,o.event,o.attempts`, e.destination, claim).Scan(&id, &event, &attempts)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if e.send(ctx, id, event) {
		_, err := e.db.Exec(ctx, `DELETE FROM audit_outbox WHERE id=$1 AND claim=$2`, id, claim)
		if err == nil {
			e.delivery.WithLabelValues("accepted").Inc()
		}
		return true, err
	}
	e.delivery.WithLabelValues("retry").Inc()
	seconds := 1 << min(attempts, 8)
	_, err = e.db.Exec(ctx, `UPDATE audit_outbox SET claim=NULL,attempts=least(attempts,1000000)+1,
		visible_at=now()+make_interval(secs => $3::double precision) WHERE id=$1 AND claim=$2`, id, claim, float64(seconds))
	return true, err
}

func (e *AuditExporter) send(ctx context.Context, id uuid.UUID, event []byte) bool {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint, bytes.NewReader(event))
	if err != nil {
		return false
	}
	request.Header.Set("Content-Type", "application/cloudevents+json")
	request.Header.Set("Idempotency-Key", id.String())
	if e.token != "" {
		request.Header.Set("Authorization", "Bearer "+e.token)
	}
	response, err := e.client.Do(request)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	return response.StatusCode >= 200 && response.StatusCode < 300
}
