#!/usr/bin/env bash
set -euo pipefail

set -a
# shellcheck disable=SC1091
source /tmp/c20/c20.env
set +a

C20_DIR=/tmp/c20
DC=c20-h38-dc
SQL=c20-h38-mssql
REALM=EXAMPLE.LOCAL
DOMAIN_NETBIOS=EXAMPLE
CANARY="${C20_CANARY:?C20_CANARY must be set}"
SA_PASSWORD="${KERBEROS_SA_PASSWORD:?KERBEROS_SA_PASSWORD missing}"
ALICE_PASSWORD="${ALICE_PASSWORD:?ALICE_PASSWORD missing}"
BOB_PASSWORD="${BOB_PASSWORD:?BOB_PASSWORD missing}"

echo "C20_CONFIGURE_BEGIN utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"

echo "C20_WAIT_DC"
for i in $(seq 1 120); do
  if docker exec "$DC" samba-tool domain info 127.0.0.1 >/dev/null 2>&1; then
    echo "C20_DC_READY attempt=$i"
    break
  fi
  if [ "$i" -eq 120 ]; then
    echo "C20_DC_NOT_READY"
    docker logs --tail 100 "$DC" || true
    exit 1
  fi
  sleep 3
done

create_ad_user() {
  local user="$1"
  local password="$2"
  if docker exec "$DC" samba-tool user list | grep -qx "$user"; then
    echo "C20_AD_USER_PRESENT user=$user"
    return
  fi
  docker exec "$DC" samba-tool user create "$user" "$password" \
    --given-name="$user" --surname=C20Probe >/dev/null
  echo "C20_AD_USER_CREATED user=$user"
}

create_ad_user alice "$ALICE_PASSWORD"
create_ad_user bob "$BOB_PASSWORD"

echo "C20_SPN_ADD"
for account in 'SQL$'; do
  for spn in "MSSQLSvc/sql.example.local" "MSSQLSvc/sql.example.local:1433"; do
    docker exec "$DC" samba-tool spn add "$spn" "$account" >/dev/null 2>&1 || true
  done
done
docker exec "$DC" samba-tool spn list 'SQL$' | sed -n '1,40p' | sed 's/^/C20_SPN /'

echo "C20_EXPORT_CLIENT_KEYTABS"
for user in alice bob; do
  docker exec "$DC" bash -lc "rm -f /tmp/$user.keytab; samba-tool domain exportkeytab /tmp/$user.keytab --principal=$user@$REALM" >/dev/null
  docker cp "$DC:/tmp/$user.keytab" "$C20_DIR/$user.keytab" >/dev/null
  chmod 600 "$C20_DIR/$user.keytab"
done
echo "C20_CLIENT_KEYTABS_READY"

echo "C20_WAIT_SQL"
SQLCMD=$(docker exec "$SQL" bash -lc 'for p in /opt/mssql-tools18/bin/sqlcmd /opt/mssql-tools/bin/sqlcmd /usr/local/bin/sqlcmd; do if [ -x "$p" ]; then echo "$p"; exit 0; fi; done; command -v sqlcmd || true' 2>/dev/null || true)
if [ -n "$SQLCMD" ]; then
  echo "C20_SQLCMD=$SQLCMD"
fi

SQL_READY=false
for i in $(seq 1 150); do
  if [ -n "$SQLCMD" ] && docker exec "$SQL" "$SQLCMD" -S localhost -U sa -P "$SA_PASSWORD" -C -b -Q "SELECT 1" >/dev/null 2>&1; then
    SQL_READY=true
    echo "C20_SQL_READY attempt=$i"
    break
  fi
  sleep 2
done
if [ "$SQL_READY" != true ]; then
  echo "C20_SQL_NOT_READY"
  docker ps -a || true
  docker logs --tail 150 "$SQL" || true
  exit 1
fi

echo "C20_DEPLOY_SQL_SERVICE_KEYTAB"
docker exec "$DC" bash -lc '
  rm -f /tmp/mssql.keytab
  samba-tool domain exportkeytab /tmp/mssql.keytab --principal="SQL\$@EXAMPLE.LOCAL"
  samba-tool domain exportkeytab /tmp/mssql.keytab --principal="MSSQLSvc/sql.example.local@EXAMPLE.LOCAL"
  samba-tool domain exportkeytab /tmp/mssql.keytab --principal="MSSQLSvc/sql.example.local:1433@EXAMPLE.LOCAL"
  samba-tool domain exportkeytab /tmp/mssql.keytab --principal="host/sql.example.local@EXAMPLE.LOCAL"
' >/dev/null
docker cp "$DC:/tmp/mssql.keytab" "$C20_DIR/mssql.keytab" >/dev/null
docker cp "$C20_DIR/mssql.keytab" "$SQL:/var/opt/mssql/secrets/mssql.keytab" >/dev/null
docker exec "$SQL" chown mssql:mssql /var/opt/mssql/secrets/mssql.keytab
docker exec "$SQL" chmod 400 /var/opt/mssql/secrets/mssql.keytab
docker exec "$SQL" klist -ke /var/opt/mssql/secrets/mssql.keytab 2>/dev/null | grep -E 'MSSQLSvc/sql.example.local' | sed 's/^/C20_SQL_KEYTAB /' || true

echo "C20_WAIT_AD_USERS_IN_SQL_CONTAINER"
for user in alice bob; do
  for i in $(seq 1 30); do
    if docker exec "$SQL" getent passwd "$user" >/dev/null 2>&1; then
      echo "C20_SQL_CONTAINER_SEES_USER user=$user"
      break
    fi
    if [ "$i" -eq 30 ]; then
      echo "C20_SQL_CONTAINER_CANNOT_RESOLVE user=$user"
      docker exec "$SQL" getent passwd "$user" || true
      exit 1
    fi
    sleep 2
  done
done

echo "C20_SQL_LOGIN_AND_CANARY_SETUP"
docker exec -i "$SQL" "$SQLCMD" -S localhost -U sa -P "$SA_PASSWORD" -C -b <<SQL
USE master;
IF DB_ID(N'c20db') IS NULL EXEC(N'CREATE DATABASE c20db');
GO
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'${DOMAIN_NETBIOS}\alice')
    CREATE LOGIN [${DOMAIN_NETBIOS}\alice] FROM WINDOWS;
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'${DOMAIN_NETBIOS}\bob')
    CREATE LOGIN [${DOMAIN_NETBIOS}\bob] FROM WINDOWS;
GO
USE c20db;
IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'${DOMAIN_NETBIOS}\alice')
    CREATE USER [${DOMAIN_NETBIOS}\alice] FOR LOGIN [${DOMAIN_NETBIOS}\alice];
IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'${DOMAIN_NETBIOS}\bob')
    CREATE USER [${DOMAIN_NETBIOS}\bob] FOR LOGIN [${DOMAIN_NETBIOS}\bob];
IF OBJECT_ID(N'dbo.c20_secret', N'U') IS NULL
    CREATE TABLE dbo.c20_secret (id int NOT NULL, [value] nvarchar(200) NOT NULL);
DELETE FROM dbo.c20_secret;
INSERT INTO dbo.c20_secret (id, [value]) VALUES (1, N'${CANARY}');
GRANT SELECT ON dbo.c20_secret TO [${DOMAIN_NETBIOS}\alice];
DENY SELECT ON dbo.c20_secret TO [${DOMAIN_NETBIOS}\bob];
GO
USE master;
GRANT VIEW SERVER STATE TO [${DOMAIN_NETBIOS}\alice];
GRANT VIEW SERVER STATE TO [${DOMAIN_NETBIOS}\bob];
GO
SQL

echo "C20_SQL_VERSION"
docker exec "$SQL" "$SQLCMD" -S localhost -U sa -P "$SA_PASSWORD" -C -h -1 -W -Q "SET NOCOUNT ON; SELECT LEFT(@@VERSION, 120)" | sed 's/^/C20_SQL_VERSION /'

echo "C20_SQL_PRINCIPALS"
docker exec "$SQL" "$SQLCMD" -S localhost -U sa -P "$SA_PASSWORD" -C -h -1 -W -Q "SET NOCOUNT ON; SELECT name, type_desc FROM sys.server_principals WHERE name IN (N'${DOMAIN_NETBIOS}\\alice', N'${DOMAIN_NETBIOS}\\bob') ORDER BY name" | sed 's/^/C20_SQL_PRINCIPAL /'

echo "C20_SQL_CANARY"
docker exec "$SQL" "$SQLCMD" -S localhost -U sa -P "$SA_PASSWORD" -C -h -1 -W -d c20db -Q "SET NOCOUNT ON; SELECT [value] FROM dbo.c20_secret" | sed 's/^/C20_SQL_SECRET /'

echo "C20_CONFIGURE_END utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
