package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	api "example.com/secret-manager/gen/manager/v1"
	"example.com/secret-manager/internal/auth"
	"example.com/secret-manager/internal/manager"
	"example.com/secret-manager/internal/provider"
	"example.com/secret-manager/internal/seal"
	"example.com/secret-manager/internal/storage"
	"example.com/secret-manager/web"
	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/encoding/protojson"
	csi "sigs.k8s.io/secrets-store-csi-driver/provider/v1alpha1"
)

func main() {
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch flag.Arg(0) {
	case "", "serve":
		err = serve(ctx)
	case "csi":
		err = serveCSI(ctx)
	default:
		err = errors.New("expected serve or csi")
	}
	if err != nil {
		slog.Error("service stopped", "error", err)
		os.Exit(1)
	}
}

func setting(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func serve(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	startup, cancelStartup := context.WithTimeout(ctx, 90*time.Second)
	defer cancelStartup()
	admins := strings.FieldsFunc(os.Getenv("OIDC_ADMIN_SUBJECTS"), func(r rune) bool { return r == ',' })
	for _, subject := range admins {
		if !manager.ValidPrincipal("oidc:" + subject) {
			return errors.New("invalid OIDC administrator subject")
		}
	}
	dsn := os.Getenv("DATABASE_URL")
	if path := os.Getenv("DATABASE_URL_FILE"); path != "" {
		secret, err := os.ReadFile(path)
		if err != nil {
			return errors.New("database URL file unavailable")
		}
		dsn = strings.TrimSpace(string(secret))
		clear(secret)
		if dsn == "" {
			return errors.New("database URL file is empty")
		}
	}
	dbStartup, cancelDBStartup := context.WithTimeout(startup, time.Minute)
	pool, err := storage.OpenAtStartup(dbStartup, dsn)
	cancelDBStartup()
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return errors.New("PostgreSQL unavailable after waiting for startup")
		}
		return errors.New("verified PostgreSQL connection failed")
	}
	defer pool.Close()
	if err := storage.Migrate(startup, pool); err != nil {
		slog.Error("database migration failed", "error", err)
		return errors.New("database migration failed")
	}

	identities := &auth.Auth{TrustDomain: os.Getenv("SPIFFE_TRUST_DOMAIN")}
	if issuer := os.Getenv("OIDC_ISSUER"); issuer != "" {
		if len(admins) == 0 || os.Getenv("OIDC_CLIENT_ID") == "" {
			return errors.New("OIDC requires client ID and administrator subject")
		}
		clientSecret := os.Getenv("OIDC_CLIENT_SECRET")
		if path := os.Getenv("OIDC_CLIENT_SECRET_FILE"); path != "" {
			secret, err := os.ReadFile(path)
			if err != nil {
				return errors.New("OIDC client secret file unavailable")
			}
			clientSecret = strings.TrimRight(string(secret), "\r\n")
			clear(secret)
			if clientSecret == "" {
				return errors.New("OIDC client secret file is empty")
			}
		}
		shturvalCompat, err := strconv.ParseBool(setting("OIDC_SHTURVAL_COMPAT", "false"))
		if err != nil {
			return errors.New("OIDC_SHTURVAL_COMPAT must be a boolean")
		}
		identities.OIDC, err = auth.ConnectOIDC(startup, issuer, os.Getenv("OIDC_CLIENT_ID"), clientSecret,
			os.Getenv("PUBLIC_ORIGIN"), shturvalCompat)
		if err != nil {
			return errors.New("OIDC discovery or configuration failed")
		}
		if err := identities.OIDC.ConfigureGroups(os.Getenv("OIDC_GROUPS_CLAIM"), os.Getenv("OIDC_GROUPS_SCOPE")); err != nil {
			return err
		}
	}
	discovery, err := strconv.ParseBool(setting("KUBERNETES_NAMESPACE_DISCOVERY", "false"))
	if err != nil {
		return errors.New("KUBERNETES_NAMESPACE_DISCOVERY must be a boolean")
	}
	audience := os.Getenv("KUBERNETES_AUDIENCE")
	tokenTarget := os.Getenv("KUBERNETES_ENGINE_SERVICE_ACCOUNT")
	var namespaces manager.NamespaceSource
	if audience != "" || discovery || tokenTarget != "" {
		identities.Kube, err = auth.InCluster(audience)
		if err != nil {
			return err
		}
		if discovery {
			namespaces = identities.Kube
		}
	}
	vaultCompat, err := strconv.ParseBool(setting("VAULT_COMPAT_ENABLED", "false"))
	if err != nil {
		return errors.New("VAULT_COMPAT_ENABLED must be a boolean")
	}
	if vaultCompat && audience == "" {
		return errors.New("Vault compatibility requires Kubernetes TokenReview")
	}
	var kmsClient seal.KMS
	if socket := os.Getenv("KMS_SOCKET"); socket != "" {
		client, err := seal.ConnectKMS(socket)
		if err != nil {
			return err
		}
		defer client.Close()
		kmsClient = client
	}
	registry := prometheus.NewRegistry()
	registry.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	suite, err := seal.ParseSuite(setting("ENCRYPTION_SUITE", string(seal.AES)))
	if err != nil {
		return err
	}
	m := manager.New(pool, suite, kmsClient, admins, setting("AUDIT_SOURCE", "urn:secret-manager"), os.Stdout, registry, namespaces)
	defer m.Close()
	perIP, ipErr := strconv.Atoi(setting("API_RATE_PER_IP", "0"))
	perIdentity, identityErr := strconv.Atoi(setting("API_RATE_PER_IDENTITY", "0"))
	burst, burstErr := strconv.Atoi(setting("API_RATE_BURST", "20"))
	if ipErr != nil || identityErr != nil || burstErr != nil {
		return errors.New("API rates must be integers")
	}
	identities.Admission, err = auth.NewAdmission(os.Getenv("API_ALLOWED_CIDRS"), os.Getenv("API_TRUSTED_PROXIES"), perIP, perIdentity, burst)
	if err != nil {
		return err
	}
	identities.AuditReject = m.AuditSecurityRejection
	if identities.OIDC != nil {
		identities.OIDC.AuditReject = identities.AuditReject
	}
	if target := os.Getenv("AUDIT_SIEM_URL"); target != "" {
		exporter, err := storage.NewAuditExporter(pool, target, os.Getenv("AUDIT_SIEM_CA_FILE"), os.Getenv("AUDIT_SIEM_TOKEN_FILE"), registry)
		if err != nil {
			return err
		}
		m.SetAuditDestination(exporter.Destination())
		policy, err := manager.LoadAuditExportPolicy(os.Getenv("AUDIT_EXPORT_POLICY_FILE"))
		if err != nil {
			return err
		}
		m.SetAuditExportPolicy(policy)
		exportDone := make(chan struct{})
		go func() { defer close(exportDone); exporter.Run(ctx) }()
		defer func() { cancel(); <-exportDone }()
	}
	registry.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "secret_manager_unsealed",
		Help: "Whether the local replica has its master key in memory.",
	}, func() float64 {
		if m.Ready() {
			return 1
		}
		return 0
	}))
	tickDone := make(chan struct{})
	go func() {
		defer close(tickDone)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		lastFailure := false
		for {
			failed := m.Tick(ctx) != nil
			if failed && !lastFailure && ctx.Err() == nil {
				slog.Warn("master key state check or recovery temporarily unavailable")
			}
			lastFailure = failed
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	defer func() { cancel(); <-tickDone }()

	errs := make(chan error, 3)
	var engines provider.Engines
	if path := os.Getenv("SERVICE_CREDENTIALS_CONFIG_FILE"); path != "" {
		engines.Services, err = provider.LoadServiceEngines(path, os.Getenv("SERVICE_CREDENTIALS_CA_FILE"))
		if err != nil {
			return err
		}
	}
	if path := os.Getenv("LDAP_CREDENTIALS_CONFIG_FILE"); path != "" {
		engines.LDAP, err = provider.LoadLDAPEngine(path, os.Getenv("LDAP_CREDENTIALS_CA_FILE"))
		if err != nil {
			return err
		}
	}
	if path := os.Getenv("MYSQL_CREDENTIALS_CONFIG_FILE"); path != "" {
		var closeDB func() error
		engines.MySQL, closeDB, err = provider.LoadMySQLEngine(path, os.Getenv("MYSQL_CREDENTIALS_CA_FILE"))
		if err != nil {
			return err
		}
		defer closeDB()
	}
	engines.RunExternalCleanup(ctx, m)
	if tokenTarget != "" {
		engines.Kubernetes, err = provider.NewKubernetesEngine(identities.Kube, os.Getenv("KUBERNETES_ENGINE_NAMESPACE"),
			tokenTarget, os.Getenv("KUBERNETES_ENGINE_AUDIENCE"))
		if err != nil {
			return err
		}
	}
	if key := os.Getenv("SSH_CA_KEY_FILE"); key != "" {
		engines.SSH, err = provider.LoadSSHIssuer(key, os.Getenv("SSH_PRINCIPAL"))
		if err != nil {
			return err
		}
	}
	if path := os.Getenv("LEASE_DATABASE_DSN_FILE"); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return errors.New("lease database configuration unavailable")
		}
		engines.Database, err = provider.OpenLeaseDatabase(ctx, strings.TrimSpace(string(raw)))
		clear(raw)
		if err != nil {
			return err
		}
		defer engines.Database.Close()
		go engines.Sweep(ctx)
	}
	if cert, key := os.Getenv("PKI_CA_CERT"), os.Getenv("PKI_CA_KEY"); cert != "" || key != "" {
		engines.Issuer, err = provider.LoadIssuer(cert, key)
		if err != nil {
			return err
		}
		if origin := os.Getenv("PKI_REVOCATION_ORIGIN"); origin != "" {
			if err := engines.Issuer.SetRevocationOrigin(origin); err != nil {
				return err
			}
		}
	}
	public, rpc, err := endpoint(ctx, m, identities, engines, false, vaultCompat)
	if err != nil {
		return err
	}
	public.Addr = setting("HTTPS_ADDR", ":8443")
	public.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	certFile, keyFile := os.Getenv("TLS_CERT"), os.Getenv("TLS_KEY")
	if certFile == "" || keyFile == "" {
		return errors.New("TLS certificate and key required")
	}
	go func() { errs <- public.ListenAndServeTLS(certFile, keyFile) }()
	defer rpc.Stop()
	servers := []*http.Server{public}
	if identities.TrustDomain != "" {
		domain, err := spiffeid.TrustDomainFromString(identities.TrustDomain)
		if err != nil {
			return err
		}
		source, err := workloadapi.NewX509Source(startup)
		if err != nil {
			return err
		}
		defer source.Close()
		spiffeServer, spiffeRPC, err := endpoint(ctx, m, identities, engines, true, false)
		if err != nil {
			return err
		}
		defer spiffeRPC.Stop()
		spiffeServer.Addr = setting("SPIFFE_ADDR", ":8444")
		spiffeServer.TLSConfig = tlsconfig.MTLSServerConfig(source, source, tlsconfig.AuthorizeMemberOf(domain))
		go func() { errs <- spiffeServer.ListenAndServeTLS("", "") }()
		servers = append(servers, spiffeServer)
	}

	health := http.NewServeMux()
	health.Handle("GET /metrics", promhttp.HandlerFor(registry, promhttp.HandlerOpts{}))
	health.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	health.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ready, cancel := context.WithTimeout(r.Context(), time.Second)
		defer cancel()
		if !m.ReadyForData(ready) {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	metrics := &http.Server{Addr: setting("METRICS_ADDR", ":9090"), Handler: health, ReadHeaderTimeout: 5 * time.Second}
	servers = append(servers, metrics)
	go func() { errs <- metrics.ListenAndServe() }()

	select {
	case <-ctx.Done():
	case err = <-errs:
	}
	drain, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	for _, server := range servers {
		_ = server.Shutdown(drain)
	}
	return err
}

func endpoint(ctx context.Context, service *manager.Manager, identities *auth.Auth, engines provider.Engines, spiffe, vaultCompat bool) (*http.Server, *grpc.Server, error) {
	rpc := grpc.NewServer(grpc.UnaryInterceptor(identities.Interceptor(spiffe)), grpc.MaxRecvMsgSize(1<<20),
		grpc.MaxSendMsgSize(8<<20))
	api.RegisterManagerServer(rpc, service)
	gateway := runtime.NewServeMux(runtime.WithMarshalerOption(runtime.MIMEWildcard, &runtime.JSONPb{
		MarshalOptions:   protojson.MarshalOptions{EmitUnpopulated: true},
		UnmarshalOptions: protojson.UnmarshalOptions{DiscardUnknown: false},
	}))
	if err := api.RegisterManagerHandlerServer(ctx, gateway, service); err != nil {
		return nil, nil, err
	}
	mux := http.NewServeMux()
	mux.Handle("/v1/", identities.HTTP(gateway, spiffe))
	engines.Routes(mux, service, func(handler http.Handler) http.Handler { return identities.HTTP(handler, spiffe) })
	mux.Handle("/eso/", identities.HTTP(provider.ESO(service), spiffe))
	if vaultCompat {
		provider.Vault(mux, service, identities.VaultReview, engines)
	}
	if !spiffe {
		mux.Handle("/", web.Handler())
		if identities.OIDC != nil {
			identities.OIDC.Routes(mux, service.IsAdmin)
		}
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		grpcRequest := r.ProtoMajor == 2 && strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc")
		if identities.Admission != nil {
			if err := identities.Admission.Request(r); err != nil {
				service.AuditSecurityRejection(r.Context(), "source", err)
				auth.RejectRequest(w, grpcRequest, err)
				return
			}
		}
		if grpcRequest {
			rpc.ServeHTTP(w, r)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		mux.ServeHTTP(w, r)
	})
	return &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 32 << 10}, rpc, nil
}

func serveCSI(ctx context.Context) error {
	addr := os.Getenv("MANAGER_GRPC_TARGET")
	audience := os.Getenv("KUBERNETES_AUDIENCE")
	socket := setting("CSI_SOCKET", "/provider/secret-manager.sock")
	if addr == "" || audience == "" || socket == "" || !filepath.IsAbs(socket) {
		return errors.New("CSI requires backend target, workload audience, and an absolute Unix socket")
	}
	transport, err := credentials.NewClientTLSFromFile(os.Getenv("MANAGER_CA"), os.Getenv("MANAGER_TLS_SERVER_NAME"))
	if err != nil {
		return err
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(transport))
	if err != nil {
		return err
	}
	defer conn.Close()
	if info, err := os.Lstat(socket); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return errors.New("provider socket path is occupied")
		}
		if err := os.Remove(socket); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer listener.Close()
	if err := os.Chmod(socket, 0o660); err != nil {
		return err
	}
	server := grpc.NewServer(grpc.MaxRecvMsgSize(1<<20), grpc.MaxSendMsgSize(2<<20))
	csi.RegisterCSIDriverProviderServer(server, &provider.CSI{Client: api.NewManagerClient(conn), Audience: audience})
	go func() {
		<-ctx.Done()
		server.Stop()
	}()
	return server.Serve(listener)
}
