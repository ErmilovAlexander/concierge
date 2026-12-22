package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	roleA          = "concierge_app_a"
	roleB          = "concierge_app_b"
	rotationSecret = "rotation-postgres-credentials"
)

var secretName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

type credential struct {
	User     string `json:"username"`
	Password string `json:"password"`
}

type secretStore struct {
	url, tokenFile, name string
	client               *http.Client
}

func newStore() (secretStore, error) {
	origin, err := url.Parse(os.Getenv("CONCIERGE_URL"))
	project := os.Getenv("PROJECT_ID")
	if err != nil || origin.Scheme != "https" || origin.Host == "" || origin.User != nil ||
		origin.RawQuery != "" || origin.Fragment != "" || strings.Trim(origin.Path, "/") != "" || project == "" {
		return secretStore{}, errors.New("invalid Concierge URL or project")
	}
	ca, err := os.ReadFile(os.Getenv("CONCIERGE_CA"))
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return secretStore{}, errors.New("Concierge CA unavailable")
	}
	name := os.Getenv("CONCIERGE_SECRET_NAME")
	if name == "" {
		name = rotationSecret
	}
	if !secretName.MatchString(name) {
		return secretStore{}, errors.New("invalid Concierge secret name")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	return secretStore{
		url:       strings.TrimRight(origin.String(), "/") + "/v1/projects/" + url.PathEscape(project) + "/secrets/" + name + "/value",
		tokenFile: os.Getenv("CONCIERGE_TOKEN_FILE"),
		name:      name,
		client: &http.Client{Transport: transport, Timeout: 4 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}, nil
}

func (s secretStore) call(ctx context.Context, method string, body []byte, result any) (int, error) {
	token, err := os.ReadFile(s.tokenFile)
	if err != nil {
		return 0, errors.New("Concierge identity unavailable")
	}
	defer clear(token)
	req, err := http.NewRequestWithContext(ctx, method, s.url, bytes.NewReader(body))
	if err != nil {
		return 0, errors.New("invalid Concierge request")
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, errors.New("Concierge request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, fmt.Errorf("Concierge returned HTTP %d", resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(result); err != nil {
		return resp.StatusCode, errors.New("invalid Concierge response")
	}
	return resp.StatusCode, nil
}

func (s secretStore) latest(ctx context.Context) (credential, uint64, error) {
	var response struct {
		Value   []byte `json:"value"`
		Version struct {
			Number uint64 `json:"number,string"`
		} `json:"version"`
	}
	status, err := s.call(ctx, http.MethodGet, nil, &response)
	if status == http.StatusNotFound {
		return credential{}, 0, nil
	}
	if err != nil {
		return credential{}, 0, err
	}
	defer clear(response.Value)
	var value credential
	if json.Unmarshal(response.Value, &value) != nil || value.User == "" ||
		value.Password == "" || response.Version.Number == 0 {
		return credential{}, 0, errors.New("invalid rotation secret")
	}
	return value, response.Version.Number, nil
}

func (s secretStore) publish(ctx context.Context, value credential, expected uint64) (uint64, error) {
	plain, err := json.Marshal(value)
	if err != nil {
		return 0, err
	}
	defer clear(plain)
	body, err := json.Marshal(struct {
		Value    []byte `json:"value"`
		Expected uint64 `json:"expectedVersion,string"`
	}{plain, expected})
	if err != nil {
		return 0, err
	}
	defer clear(body)
	var reply struct {
		Number uint64 `json:"number,string"`
	}
	_, err = s.call(ctx, http.MethodPut, body, &reply)
	if err == nil && reply.Number != expected+1 {
		err = errors.New("unexpected Concierge version after publication")
	}
	return reply.Number, err
}

func postgresConfig(dsn string) (*pgx.ConnConfig, error) {
	config, err := pgx.ParseConfig(dsn)
	if err != nil || config.TLSConfig == nil || config.TLSConfig.InsecureSkipVerify || len(config.Fallbacks) != 0 {
		return nil, errors.New("PostgreSQL requires verified TLS and a single endpoint")
	}
	return config, nil
}

func otherRole(user string) string {
	if user == roleA {
		return roleB
	}
	return roleA
}

func openPool(ctx context.Context, value credential) (*pgxpool.Pool, error) {
	dsn := os.Getenv("APP_DATABASE_URL")
	if _, err := postgresConfig(dsn); err != nil {
		return nil, err
	}
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("invalid application database configuration")
	}
	config.ConnConfig.User, config.ConnConfig.Password = value.User, value.Password
	config.MinConns, config.MaxConns = 1, 4
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, errors.New("application database pool creation failed")
	}
	if !canQuery(ctx, pool) {
		pool.Close()
		return nil, errors.New("application query rejected with new credential")
	}
	return pool, nil
}

func canQuery(ctx context.Context, pool *pgxpool.Pool) bool {
	var result int
	err := pool.QueryRow(ctx, "SELECT value FROM rotation_probe WHERE id=1").Scan(&result)
	return err == nil && result == 1
}

func rotate(ctx context.Context, store secretStore, action string, expected uint64) error {
	if store.name != rotationSecret {
		return errors.New("rotation requires the configured rotation secret")
	}
	dsn, err := os.ReadFile(os.Getenv("ROTATOR_DSN_FILE"))
	if err != nil {
		return errors.New("rotator database credential unavailable")
	}
	defer clear(dsn)
	config, err := postgresConfig(strings.TrimSpace(string(dsn)))
	if err != nil {
		return err
	}
	conn, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		return errors.New("rotator database connection failed")
	}
	defer conn.Close(context.Background())
	var locked bool
	if err := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock(26380261417)").Scan(&locked); err != nil || !locked {
		return errors.New("another credential rotation holds the database lock")
	}
	current, version, err := store.latest(ctx)
	if err != nil {
		return err
	}
	if version != 0 && current.User != roleA && current.User != roleB {
		return errors.New("rotation secret does not contain a managed login")
	}
	next := otherRole(current.User)
	switch action {
	case "stage":
		raw := make([]byte, 32)
		rand.Read(raw)
		value := credential{User: next, Password: base64.RawURLEncoding.EncodeToString(raw)}
		clear(raw)
		// The database refuses to overwrite an active role, including an unretired previous credential.
		if _, err := conn.Exec(ctx, "SELECT rotation.stage($1, $2)", value.User, value.Password); err != nil {
			return errors.New("replacement role is active or could not be prepared")
		}
		pool, err := openPool(ctx, value)
		if err != nil {
			return err
		}
		pool.Close()
		published, err := store.publish(ctx, value, version)
		if err != nil {
			return fmt.Errorf("publication not confirmed, inspect current version before retiring either role: %w", err)
		}
		fmt.Println(published)
	case "retire":
		if expected == 0 || version != expected {
			return errors.New("published version differs from the verified rollout")
		}
		pool, err := openPool(ctx, current)
		if err != nil {
			return err
		}
		pool.Close()
		if _, err := conn.Exec(ctx, "SELECT rotation.retire($1, $2)", next, current.User); err != nil {
			return errors.New("old role still has database sessions or retirement failed")
		}
		fmt.Printf("retired previous credential at version %d\n", version)
	default:
		return errors.New("expected stage or retire")
	}
	return nil
}

type workload struct {
	mu      sync.RWMutex
	pool    *pgxpool.Pool
	version uint64
}

func (w *workload) reload(ctx context.Context, store secretStore, required uint64) error {
	value, version, err := store.latest(ctx)
	if err != nil || version == 0 || version < required {
		return errors.New("required credential is not yet available")
	}
	w.mu.RLock()
	active := w.version
	w.mu.RUnlock()
	if active >= version {
		return nil
	}
	pool, err := openPool(ctx, value)
	if err != nil {
		return err
	}
	w.mu.Lock()
	old := w.pool
	w.pool, w.version = pool, version
	w.mu.Unlock()
	if old != nil {
		old.Close()
	}
	log.Printf("database credential version %d is active", version)
	return nil
}

func serve(ctx context.Context, store secretStore, hot bool) error {
	required, err := parseVersion(os.Getenv("MINIMUM_SECRET_VERSION"))
	if err != nil {
		return err
	}
	w := new(workload)
	reloadDone := make(chan struct{})
	go func() {
		defer close(reloadDone)
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := w.reload(attempt, store, required)
			cancel()
			if err == nil && !hot {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", func(out http.ResponseWriter, req *http.Request) {
		query, cancel := context.WithTimeout(req.Context(), 2*time.Second)
		defer cancel()
		w.mu.RLock()
		defer w.mu.RUnlock()
		if w.pool == nil || !canQuery(query, w.pool) {
			http.Error(out, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		out.Header().Set("Cache-Control", "no-store")
		fmt.Fprintln(out, w.version)
	})
	server := &http.Server{Addr: ":8080", Handler: mux, ReadHeaderTimeout: 3 * time.Second}
	go func() {
		<-ctx.Done()
		grace, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		_ = server.Shutdown(grace)
	}()
	err = server.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		<-reloadDone
		if w.pool != nil {
			w.pool.Close()
		}
		return nil
	}
	return err
}

func parseVersion(value string) (uint64, error) {
	if value == "" {
		return 0, nil
	}
	return strconv.ParseUint(value, 10, 64)
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("expected hot, startup, stage or retire VERSION")
	}
	store, err := newStore()
	if err != nil {
		return err
	}
	switch args[0] {
	case "hot", "startup":
		return serve(ctx, store, args[0] == "hot")
	case "stage":
		ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		return rotate(ctx, store, "stage", 0)
	case "retire":
		if len(args) != 2 {
			return errors.New("retire requires the verified version")
		}
		version, err := parseVersion(args[1])
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		return rotate(ctx, store, "retire", version)
	}
	return errors.New("expected hot, startup, stage or retire VERSION")
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}
