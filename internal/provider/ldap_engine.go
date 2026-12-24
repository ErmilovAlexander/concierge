package provider

import (
	"context"
	"crypto/tls"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"net"
	"net/url"
	"strconv"
	"time"
	"unicode/utf16"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type ldapCredentialConfig struct {
	URL      string `json:"url"`
	Mode     string `json:"mode"`
	BindDN   string `json:"bindDN"`
	Password string `json:"password"`
	UsersDN  string `json:"usersDN"`
}

type ldapCredentialBackend struct {
	config ldapCredentialConfig
	tls    *tls.Config
}

const ldapRefreshOID = "1.3.6.1.4.1.1466.101.119.1"

func LoadLDAPEngine(file, ca string) (*externalEngine, error) {
	var config ldapCredentialConfig
	if err := readEngineConfig(file, &config); err != nil {
		return nil, err
	}
	u, err := url.Parse(config.URL)
	if err != nil || u.Scheme != "ldaps" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Path != "" && u.Path != "/") || config.Password == "" || (config.Mode != "openldap" && config.Mode != "active-directory") {
		return nil, errors.New("LDAP engine requires LDAPS and a supported directory mode")
	}
	bind, bindErr := ldap.ParseDN(config.BindDN)
	users, usersErr := ldap.ParseDN(config.UsersDN)
	if bindErr != nil || usersErr != nil || len(bind.RDNs) == 0 || len(users.RDNs) == 0 || users.EqualFold(bind) || users.AncestorOfFold(bind) {
		return nil, errors.New("LDAP engine requires a dedicated users container and a separate bind account")
	}
	roots, err := engineRoots(ca)
	if err != nil {
		return nil, err
	}
	return &externalEngine{backend: &ldapCredentialBackend{config: config,
		tls: &tls.Config{ServerName: u.Hostname(), RootCAs: roots, MinVersion: tls.VersionTLS12}},
		destination: credentialDestination("ldap", u.Host, config.Mode, users.String())}, nil
}

func ldapUnavailable() error {
	return status.Error(codes.Unavailable, "directory credential operation failed")
}

func (l *ldapCredentialBackend) connection(ctx context.Context) (*ldap.Conn, func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, ldapUnavailable()
	}
	conn, err := ldap.DialURL(l.config.URL, ldap.DialWithTLSConfig(l.tls), ldap.DialWithDialer(&net.Dialer{Timeout: 4 * time.Second}))
	if err != nil {
		return nil, nil, ldapUnavailable()
	}
	conn.SetTimeout(5 * time.Second)
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	closeConn := func() { stop(); _ = conn.Close() }
	if err := conn.Bind(l.config.BindDN, l.config.Password); err != nil {
		closeConn()
		return nil, nil, ldapUnavailable()
	}
	return conn, closeConn, nil
}

func (l *ldapCredentialBackend) dn(username string) string {
	return "cn=" + ldap.EscapeDN(username) + "," + l.config.UsersDN
}

func ldapMarker(id uuid.UUID) string { return "concierge-lease:" + id.String() }

func (l *ldapCredentialBackend) issue(ctx context.Context, id uuid.UUID, ttl int) (externalCredential, error) {
	conn, done, err := l.connection(ctx)
	if err != nil {
		return externalCredential{}, err
	}
	defer done()
	username, password := credentialUsername(id), credentialPassword()
	dn := l.dn(username)
	now := time.Now().UTC().Truncate(time.Second)
	expiry := now.Add(time.Duration(ttl) * time.Second)
	entry := ldap.NewAddRequest(dn, nil)
	entry.Attribute("cn", []string{username})
	entry.Attribute("sn", []string{username})
	entry.Attribute("description", []string{ldapMarker(id)})
	if l.config.Mode == "active-directory" {
		entry.Attribute("objectClass", []string{"top", "person", "organizationalPerson", "user"})
		entry.Attribute("sAMAccountName", []string{username})
		entry.Attribute("accountExpires", []string{adExpiration(expiry)})
		entry.Attribute("userAccountControl", []string{"1049090"}) // NORMAL_ACCOUNT | NOT_DELEGATED | ACCOUNTDISABLE
	} else {
		entry.Attribute("objectClass", []string{"top", "person", "organizationalPerson", "inetOrgPerson", "dynamicObject"})
		entry.Attribute("uid", []string{username})
	}
	if err := conn.Add(entry); err != nil {
		return externalCredential{}, ldapUnavailable()
	}
	succeeded := false
	defer func() {
		if !succeeded {
			_ = conn.Del(ldap.NewDelRequest(dn, nil))
		}
	}()
	modify := ldap.NewModifyRequest(dn, nil)
	if l.config.Mode == "active-directory" {
		modify.Replace("unicodePwd", []string{adPassword(password)})
		if err := conn.Modify(modify); err != nil {
			return externalCredential{}, ldapUnavailable()
		}
		modify = ldap.NewModifyRequest(dn, nil)
		modify.Replace("userAccountControl", []string{"1049088"}) // NORMAL_ACCOUNT | NOT_DELEGATED
	} else {
		actual, err := refreshLDAP(conn, dn, ttl)
		if err != nil {
			return externalCredential{}, err
		}
		expiry = now.Add(time.Duration(actual) * time.Second)
		if _, err := conn.PasswordModify(ldap.NewPasswordModifyRequest(dn, "", password)); err != nil {
			return externalCredential{}, ldapUnavailable()
		}
		succeeded = true
		return externalCredential{Username: username, Password: password, BindDN: dn, ExpiresAt: expiry}, nil
	}
	if err := conn.Modify(modify); err != nil {
		return externalCredential{}, ldapUnavailable()
	}
	succeeded = true
	return externalCredential{Username: username, Password: password, BindDN: dn, ExpiresAt: expiry}, nil
}

func adExpiration(expiry time.Time) string {
	const unixEpochInFILETIME = 11644473600
	return strconv.FormatInt((expiry.Unix()+unixEpochInFILETIME)*10_000_000, 10)
}

func adPassword(password string) string {
	units := utf16.Encode([]rune(`"` + password + `"`))
	data := make([]byte, 2*len(units))
	for offset, unit := range units {
		binary.LittleEndian.PutUint16(data[2*offset:], unit)
	}
	return string(data)
}

func refreshLDAP(conn *ldap.Conn, dn string, ttl int) (int, error) {
	request := struct {
		Name []byte `asn1:"tag:0"`
		TTL  int    `asn1:"tag:1"`
	}{Name: []byte(dn), TTL: ttl}
	der, err := asn1.Marshal(request)
	if err != nil {
		return 0, ldapUnavailable()
	}
	payload := ber.NewString(ber.ClassContext, ber.TypePrimitive, 1, string(der), "LDAP refresh requestValue")
	response, err := conn.Extended(ldap.NewExtendedRequest(ldapRefreshOID, payload))
	if err != nil || response == nil || response.Value == nil {
		return 0, ldapUnavailable()
	}
	var result struct {
		TTL int `asn1:"tag:1"`
	}
	if rest, err := asn1.Unmarshal(response.Value.Data.Bytes(), &result); err != nil || len(rest) != 0 || result.TTL < 1 || result.TTL > ttl {
		return 0, status.Error(codes.FailedPrecondition, "directory did not enforce the requested maximum TTL")
	}
	return result.TTL, nil
}

func (l *ldapCredentialBackend) revoke(ctx context.Context, id uuid.UUID) error {
	conn, done, err := l.connection(ctx)
	if err != nil {
		return err
	}
	defer done()
	dn := l.dn(credentialUsername(id))
	match, err := conn.Compare(dn, "description", ldapMarker(id))
	if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		return nil
	}
	if err != nil {
		return ldapUnavailable()
	}
	if !match {
		return status.Error(codes.FailedPrecondition, "directory lease identity changed")
	}
	if l.config.Mode == "active-directory" {
		modify := ldap.NewModifyRequest(dn, nil)
		modify.Replace("userAccountControl", []string{"1049090"})
		if err := conn.Modify(modify); err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return ldapUnavailable()
		}
	}
	if err := conn.Del(ldap.NewDelRequest(dn, nil)); err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		return ldapUnavailable()
	}
	return nil
}
