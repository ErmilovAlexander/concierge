package provider

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var mysqlSchemaName = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{0,63}$`)

type mysqlCredentialConfig struct {
	Address     string `json:"address"`
	Username    string `json:"username"`
	Password    string `json:"password"`
	ReadSchema  string `json:"readSchema"`
	EventSchema string `json:"eventSchema"`
}

type mysqlCredentialBackend struct {
	config mysqlCredentialConfig
	db     *sql.DB
}

func LoadMySQLEngine(file, ca string) (*externalEngine, func() error, error) {
	var config mysqlCredentialConfig
	if err := readEngineConfig(file, &config); err != nil {
		return nil, nil, err
	}
	host, port, err := net.SplitHostPort(config.Address)
	portNumber, portErr := strconv.Atoi(port)
	if err != nil || portErr != nil || host == "" || portNumber < 1 || portNumber > 65535 || config.Username == "" || config.Password == "" ||
		!mysqlSchemaName.MatchString(config.ReadSchema) || !mysqlSchemaName.MatchString(config.EventSchema) || config.ReadSchema == config.EventSchema {
		return nil, nil, errors.New("MySQL engine requires a TLS endpoint, a login and two distinct schema names")
	}
	roots, err := engineRoots(ca)
	if err != nil {
		return nil, nil, err
	}
	connection := mysql.NewConfig()
	connection.Net, connection.Addr, connection.User, connection.Passwd = "tcp", config.Address, config.Username, config.Password
	connection.TLS = &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12}
	connection.Timeout, connection.ReadTimeout, connection.WriteTimeout = 4*time.Second, 5*time.Second, 5*time.Second
	connector, err := mysql.NewConnector(connection)
	if err != nil {
		return nil, nil, errors.New("invalid MySQL engine connection")
	}
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(4)
	backend := &mysqlCredentialBackend{config: config, db: db}
	return &externalEngine{backend: backend, destination: credentialDestination("mysql", config.Address, config.ReadSchema, config.EventSchema)}, db.Close, nil
}

func mysqlUnavailable() error {
	return status.Error(codes.Unavailable, "MySQL credential operation failed")
}

func (m *mysqlCredentialBackend) issue(ctx context.Context, id uuid.UUID, ttl int) (externalCredential, error) {
	conn, err := m.db.Conn(ctx)
	if err != nil {
		return externalCredential{}, mysqlUnavailable()
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "SET SESSION time_zone = '+00:00'"); err != nil {
		return externalCredential{}, mysqlUnavailable()
	}
	var scheduler string
	var epoch int64
	if err := conn.QueryRowContext(ctx, "SELECT @@GLOBAL.event_scheduler,UNIX_TIMESTAMP()").Scan(&scheduler, &epoch); err != nil {
		return externalCredential{}, mysqlUnavailable()
	}
	if scheduler != "ON" {
		return externalCredential{}, status.Error(codes.FailedPrecondition, "MySQL Event Scheduler must be enabled")
	}
	expiry := time.Unix(epoch+int64(ttl), 0).UTC()
	username, password := credentialUsername(id), credentialPassword()
	// SQL account names and passwords come from fixed alphabets controlled by the engine.
	account := "'" + username + "'@'%'"
	if _, err := conn.ExecContext(ctx, "CREATE USER "+account+" IDENTIFIED BY '"+password+"' REQUIRE SSL WITH MAX_USER_CONNECTIONS 4 ACCOUNT LOCK"); err != nil {
		return externalCredential{}, mysqlUnavailable()
	}
	succeeded := false
	defer func() {
		if !succeeded {
			cleanup, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer done()
			_ = conn.Close()
			_ = m.revoke(cleanup, id)
		}
	}()
	if _, err := conn.ExecContext(ctx, "GRANT SELECT ON `"+m.config.ReadSchema+"`.* TO "+account); err != nil {
		return externalCredential{}, mysqlUnavailable()
	}
	event := fmt.Sprintf("CREATE EVENT %s ON SCHEDULE AT '%s' ON COMPLETION NOT PRESERVE DO DROP USER IF EXISTS %s",
		m.eventName(username), expiry.Format(time.DateTime), account)
	if _, err := conn.ExecContext(ctx, event); err != nil {
		return externalCredential{}, mysqlUnavailable()
	}
	if _, err := conn.ExecContext(ctx, "ALTER USER "+account+" ACCOUNT UNLOCK"); err != nil {
		return externalCredential{}, mysqlUnavailable()
	}
	succeeded = true
	return externalCredential{Username: username, Password: password, ExpiresAt: expiry}, nil
}

func (m *mysqlCredentialBackend) eventName(username string) string {
	return "`" + m.config.EventSchema + "`.`" + username + "`"
}

func (m *mysqlCredentialBackend) revoke(ctx context.Context, id uuid.UUID) error {
	username := credentialUsername(id)
	if _, err := m.db.ExecContext(ctx, "DROP USER IF EXISTS '"+username+"'@'%'"); err != nil {
		return mysqlUnavailable()
	}
	if _, err := m.db.ExecContext(ctx, "DROP EVENT IF EXISTS "+m.eventName(username)); err != nil {
		return mysqlUnavailable()
	}
	return nil
}
