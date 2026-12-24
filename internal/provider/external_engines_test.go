package provider

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/go-sql-driver/mysql"
	"github.com/google/uuid"
)

func TestActiveDirectoryLeaseEncoding(t *testing.T) {
	if got := adExpiration(time.Unix(0, 0)); got != "116444736000000000" {
		t.Fatalf("unexpected FILETIME epoch: %s", got)
	}
	if got := hex.EncodeToString([]byte(adPassword("aB"))); got != "2200610042002200" {
		t.Fatal("AD password is not surrounded by UTF-16LE quotes")
	}
}

func TestOpenLDAPDynamicCredential(t *testing.T) {
	config, ca := os.Getenv("LDAP_ENGINE_TEST_CONFIG"), os.Getenv("EXTERNAL_ENGINE_TEST_CA")
	if config == "" {
		t.Skip("requires an isolated OpenLDAP server with the DDS overlay")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	engine, err := LoadLDAPEngine(config, ca)
	if err != nil {
		t.Fatal(err)
	}
	backend := engine.backend.(*ldapCredentialBackend)
	id := uuid.New()
	credential, err := backend.issue(ctx, id, 60)
	if err != nil {
		t.Fatal(err)
	}
	defer backend.revoke(ctx, id)
	bind := func() error {
		conn, err := ldap.DialURL(backend.config.URL, ldap.DialWithTLSConfig(backend.tls))
		if err != nil {
			return err
		}
		defer conn.Close()
		return conn.Bind(credential.BindDN, credential.Password)
	}
	if err := bind(); err != nil {
		t.Fatal("issued LDAP credential cannot bind")
	}
	if err := backend.revoke(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := bind(); !ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
		t.Fatal("directory did not reject the revoked credential")
	}
}

func TestMySQLDynamicCredential(t *testing.T) {
	config, ca := os.Getenv("MYSQL_ENGINE_TEST_CONFIG"), os.Getenv("EXTERNAL_ENGINE_TEST_CA")
	if config == "" {
		t.Skip("requires an isolated TLS-enabled MySQL instance")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	engine, closeDB, err := LoadMySQLEngine(config, ca)
	if err != nil {
		t.Fatal(err)
	}
	defer closeDB()
	backend := engine.backend.(*mysqlCredentialBackend)
	roots, err := engineRoots(ca)
	if err != nil {
		t.Fatal(err)
	}
	client := func(credential externalCredential) *sql.DB {
		t.Helper()
		cfg := mysql.NewConfig()
		cfg.Net, cfg.Addr, cfg.User, cfg.Passwd = "tcp", backend.config.Address, credential.Username, credential.Password
		cfg.DBName = backend.config.ReadSchema
		cfg.TLS = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, ServerName: "127.0.0.1"}
		connector, err := mysql.NewConnector(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return sql.OpenDB(connector)
	}
	id := uuid.New()
	credential, err := backend.issue(ctx, id, 60)
	if err != nil {
		t.Fatal(err)
	}
	defer backend.revoke(ctx, id)
	connection := client(credential)
	var probe int
	if err := connection.QueryRowContext(ctx, "SELECT proof FROM readonly_probe").Scan(&probe); err != nil || probe != 1 {
		t.Fatal("issued MySQL account cannot query the allowed schema")
	}
	if _, err := connection.ExecContext(ctx, "INSERT INTO readonly_probe (proof) VALUES (2)"); err == nil {
		t.Fatal("read-only MySQL lease allowed a write")
	}
	connection.Close()
	if err := backend.revoke(ctx, id); err != nil {
		t.Fatal(err)
	}
	connection = client(credential)
	defer connection.Close()
	var notAllowed *mysql.MySQLError
	if err := connection.PingContext(ctx); !errors.As(err, &notAllowed) || notAllowed.Number != 1045 {
		t.Fatal("MySQL did not confirm revocation on a new login")
	}

	expiringID := uuid.New()
	expiring, err := backend.issue(ctx, expiringID, 6)
	if err != nil {
		t.Fatal(err)
	}
	defer backend.revoke(ctx, expiringID)
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		connection := client(expiring)
		err := connection.PingContext(ctx)
		connection.Close()
		if errors.As(err, &notAllowed) && notAllowed.Number == 1045 {
			return
		}
		if err != nil {
			t.Fatal("could not verify MySQL expiry")
		}
		time.Sleep(time.Second)
	}
	t.Fatal("expired MySQL account was not removed by the scheduler")
}
