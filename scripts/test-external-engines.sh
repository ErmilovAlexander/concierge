#!/usr/bin/env bash
set -euo pipefail

backend=${1:?specify openldap or mysql}
if [[ "$backend" != openldap && "$backend" != mysql ]]; then exit 2; fi

fixture=$(mktemp -d)
cleanup() {
  docker rm -f concierge-engine-ldap concierge-engine-mysql >/dev/null 2>&1 || true
  rm -rf "$fixture"
}
trap cleanup EXIT
chmod 755 "$fixture"

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=Concierge-Engine-Test-CA \
  -addext basicConstraints=critical,CA:TRUE -keyout "$fixture/ca.key" -out "$fixture/ca.crt"
openssl req -new -newkey rsa:2048 -nodes -subj /CN=localhost \
  -keyout "$fixture/server.key" -out "$fixture/server.csr"
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > "$fixture/server.ext"
openssl x509 -req -in "$fixture/server.csr" -CA "$fixture/ca.crt" -CAkey "$fixture/ca.key" \
  -CAcreateserial -days 1 -extfile "$fixture/server.ext" -out "$fixture/server.crt"

if [[ "$backend" == openldap ]]; then
cat > "$fixture/slapd.conf" <<'CONF'
include /etc/ldap/schema/core.schema
include /etc/ldap/schema/cosine.schema
include /etc/ldap/schema/inetorgperson.schema
TLSCertificateFile /etc/ldap/fixture/server.crt
TLSCertificateKeyFile /etc/ldap/fixture/server.key
TLSCACertificateFile /etc/ldap/fixture/ca.crt
modulepath /usr/lib/ldap
moduleload back_mdb
moduleload dds
database mdb
maxsize 10485760
suffix "dc=example,dc=invalid"
rootdn "cn=fixture,dc=example,dc=invalid"
rootpw fixture-local-directory-root
directory /var/lib/ldap/fixture
overlay dds
dds-min-ttl 1s
dds-default-ttl 2m
CONF
docker run --detach --name concierge-engine-ldap --publish 127.0.0.1::1636 \
  --volume "$fixture:/fixture-tls:ro" ubuntu:24.04 \
  bash -ec 'apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends slapd;
    mkdir -p /etc/ldap/fixture /var/lib/ldap/fixture;
    cp /fixture-tls/slapd.conf /fixture-tls/server.key /fixture-tls/server.crt /fixture-tls/ca.crt /etc/ldap/fixture/;
    chown -R openldap:openldap /etc/ldap/fixture /var/lib/ldap/fixture;
    /usr/sbin/slaptest -u -f /etc/ldap/fixture/slapd.conf;
    exec /usr/sbin/slapd -u openldap -g openldap -f /etc/ldap/fixture/slapd.conf -h "ldaps://0.0.0.0:1636/" -d 256'
ldap_port=$(docker port concierge-engine-ldap 1636/tcp)
ldap_port=${ldap_port##*:}
[[ "$ldap_port" =~ ^[0-9]+$ ]]
ldap_url="ldaps://127.0.0.1:$ldap_port"
export LDAPTLS_CACERT="$fixture/ca.crt"
for attempt in {1..60}; do
  if ldapwhoami -x -H "$ldap_url" -D 'cn=fixture,dc=example,dc=invalid' -w fixture-local-directory-root >/dev/null 2>&1; then
    break
  fi
  if [[ "$attempt" == 60 ]]; then
    ldapwhoami -x -H "$ldap_url" -D 'cn=fixture,dc=example,dc=invalid' -w fixture-local-directory-root || true
    docker logs concierge-engine-ldap
    exit 1
  fi
  sleep 1
done
ldapadd -x -H "$ldap_url" -D 'cn=fixture,dc=example,dc=invalid' -w fixture-local-directory-root <<'LDIF'
dn: dc=example,dc=invalid
objectClass: top
objectClass: domain
dc: example

dn: ou=leases,dc=example,dc=invalid
objectClass: top
objectClass: organizationalUnit
ou: leases
LDIF
printf '{"url":"%s","mode":"openldap","bindDN":"cn=fixture,dc=example,dc=invalid","password":"fixture-local-directory-root","usersDN":"ou=leases,dc=example,dc=invalid"}\n' "$ldap_url" > "$fixture/ldap.json"
LDAP_ENGINE_TEST_CONFIG="$fixture/ldap.json" EXTERNAL_ENGINE_TEST_CA="$fixture/ca.crt" \
  go test -count=1 -v -run '^TestOpenLDAPDynamicCredential$' ./internal/provider || { docker logs --tail 40 concierge-engine-ldap; exit 1; }
exit 0
fi

export MYSQL_ROOT_PASSWORD='fixture-local-mysql-root'
docker run --detach --name concierge-engine-mysql --publish 127.0.0.1::3306 \
  --env MYSQL_ROOT_PASSWORD --volume "$fixture:/fixture-tls:ro" mysql:8.4 \
  sh -ec 'mkdir -p /server-tls; cp /fixture-tls/server.key /fixture-tls/server.crt /fixture-tls/ca.crt /server-tls;
    chown -R mysql:mysql /server-tls; chmod 600 /server-tls/server.key;
    exec /usr/local/bin/docker-entrypoint.sh mysqld --event-scheduler=ON --require-secure-transport=ON \
      --ssl-ca=/server-tls/ca.crt --ssl-cert=/server-tls/server.crt --ssl-key=/server-tls/server.key'
mysql_admin() {
  docker exec -i -e MYSQL_PWD="$MYSQL_ROOT_PASSWORD" concierge-engine-mysql mysql -uroot \
    --protocol=TCP -h 127.0.0.1 --ssl-mode=VERIFY_IDENTITY --ssl-ca=/server-tls/ca.crt "$@"
}
for attempt in {1..45}; do
  if mysql_admin -e 'SELECT 1' </dev/null >/dev/null 2>&1; then break; fi
  if [[ "$attempt" == 45 ]]; then docker logs concierge-engine-mysql; exit 1; fi
  sleep 1
done
mysql_admin <<'SQL'
CREATE DATABASE fixture_app;
CREATE DATABASE fixture_events;
CREATE TABLE fixture_app.readonly_probe (proof int NOT NULL);
INSERT INTO fixture_app.readonly_probe VALUES (1);
CREATE USER 'fixture_lease'@'%' IDENTIFIED BY 'fixture-local-mysql-lease' REQUIRE SSL;
GRANT CREATE USER ON *.* TO 'fixture_lease'@'%';
GRANT SELECT ON fixture_app.* TO 'fixture_lease'@'%' WITH GRANT OPTION;
GRANT EVENT ON fixture_events.* TO 'fixture_lease'@'%';
SQL
port=$(docker port concierge-engine-mysql 3306/tcp)
port=${port##*:}
[[ "$port" =~ ^[0-9]+$ ]]
printf '{"address":"127.0.0.1:%s","username":"fixture_lease","password":"fixture-local-mysql-lease","readSchema":"fixture_app","eventSchema":"fixture_events"}\n' "$port" > "$fixture/mysql.json"

MYSQL_ENGINE_TEST_CONFIG="$fixture/mysql.json" EXTERNAL_ENGINE_TEST_CA="$fixture/ca.crt" \
  go test -count=1 -v -run '^TestMySQLDynamicCredential$' ./internal/provider || { docker logs --tail 40 concierge-engine-mysql; exit 1; }
