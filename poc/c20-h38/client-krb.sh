#!/usr/bin/env bash
set -euo pipefail

C20_DIR=/tmp/c20
cat > "$C20_DIR/krb5.conf" <<'EOF'
[libdefaults]
    default_realm = EXAMPLE.LOCAL
    dns_lookup_realm = false
    dns_lookup_kdc = false
    rdns = false
    forwardable = true
    default_ccache_name = FILE:/tmp/c20/cc_default

[realms]
    EXAMPLE.LOCAL = {
        kdc = 127.0.0.1:8888
        default_domain = example.local
    }

[domain_realm]
    .example.local = EXAMPLE.LOCAL
    example.local = EXAMPLE.LOCAL
EOF

if ! grep -qE '(^|[[:space:]])sql\.example\.local([[:space:]]|$)' /etc/hosts; then
  echo '127.0.0.1 sql.example.local' | sudo tee -a /etc/hosts >/dev/null
fi
getent hosts sql.example.local | sed 's/^/C20_HOST /'

for user in alice bob; do
  ccache="$C20_DIR/cc_$user"
  rm -f "$ccache"
  env KRB5_CONFIG="$C20_DIR/krb5.conf" KRB5CCNAME="FILE:$ccache" \
    kinit -kt "$C20_DIR/$user.keytab" "$user@EXAMPLE.LOCAL"
  env KRB5_CONFIG="$C20_DIR/krb5.conf" KRB5CCNAME="FILE:$ccache" \
    klist | sed -n '1,8p' | sed "s/^/C20_KLIST_${user^^} /"
done

echo "C20_CLIENT_KRB_READY"
