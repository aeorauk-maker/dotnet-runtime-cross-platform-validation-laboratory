#!/usr/bin/env bash
# Inert AD default-ACL capability measurement in a disposable Samba AD-equivalent lab domain.
# Purpose: measure, as an ORDINARY authenticated user, which directory/DNS write capabilities are
# granted by the domain's ACTUAL default ACLs. No exploit payload; lab-only dummy credentials.
# All observations are printed raw with exit codes. Nothing here is customer data.
set -uo pipefail

EVID=/tmp/l15-evidence
rm -rf "$EVID"; mkdir -p "$EVID"; chmod 755 "$EVID"
exec > >(tee "$EVID/full-measure.log") 2>&1

ADMINPW='L15LabAdmin!23'
ALICEPW='L15LabAlice!23'
BOBPW='L15LabBob!23'
DOMAIN='LAB'
REALM='LAB.EXAMPLE'
ZONE='lab.example'
DCHOST='l15dc'
DCFQDN="${DCHOST}.${ZONE}"
DCSAM="${DCHOST^^}\$"
BASEDN="DC=${DOMAIN,,},DC=example"
DNSDN="DC=DomainDnsZones,${BASEDN}"

ts(){ date -u +%Y-%m-%dT%H:%M:%SZ; }
SEC(){ echo; echo "===================== ${*} @ $(ts) ====================="; }
T(){ local d="$1"; shift; echo; echo "### ${d}"; echo "\$ $*"; "$@" 2>&1; echo "[rc=$?]"; }
SDDL(){ # $1 = object DN ; tries samba-tool dsacl then ldbsearch
  local dn="$1"
  echo; echo "### SDDL ${dn}"
  samba-tool dsacl get --objectdn="$dn" -H ldap://127.0.0.1 -U "Administrator%${ADMINPW}" 2>&1; echo "[dsacl rc=$?]"
  ldbsearch -H ldap://127.0.0.1 -U "Administrator%${ADMINPW}" -b "$dn" -s base --sddl nTSecurityDescriptor 2>&1; echo "[ldbsearch-sddl rc=$?]"
}

SEC "0. environment"
T "date" date -u
T "os" bash -c '. /etc/os-release; echo "$PRETTY_NAME"'
T "kernel" uname -a
T "hostname" hostname
T "samba version" samba --version
T "samba-tool version" samba-tool --version
T "ip -4 addr" bash -c "ip -4 addr show | grep -E 'inet ' || true"
T "disk /tmp" df -h /tmp
T "resolv.conf (left untouched)" cat /etc/resolv.conf
T "port 53/88/389/445 listeners (pre)" bash -c "ss -lntup 2>/dev/null | grep -E ':(53|88|389|445) ' || echo none"

SEC "1. hostname, hosts entry, stop package services, clean prior samba state"
hostnamectl set-hostname "$DCHOST" 2>&1 || hostname "$DCHOST" 2>&1
sed -i "/${DCHOST}/d" /etc/hosts 2>/dev/null
printf '127.0.0.1 %s %s\n' "$DCFQDN" "$DCHOST" >> /etc/hosts
T "hosts entry" grep -E "$DCHOST" /etc/hosts
for svc in smbd nmbd winbind samba-ad-dc; do systemctl stop "$svc" 2>/dev/null || true; systemctl mask "$svc" 2>/dev/null || true; done
rm -rf /var/lib/samba /var/cache/samba /etc/samba/smb.conf
T "port 53/88 listeners after package-service stop" bash -c "ss -lntup 2>/dev/null | grep -E ':(53|88) ' || echo none"

SEC "2. provision isolated AD domain (Samba AD-equivalent; default provisioning templates)"
T "samba-tool domain provision" samba-tool domain provision --realm="$REALM" --domain="$DOMAIN" --server-role=dc --dns-backend=SAMBA_INTERNAL --adminpass="$ADMINPW" --option="dns forwarder=8.8.8.8"

SEC "2b. local-only Kerberos client config (KDC 127.0.0.1; no resolver change)"
cat > /etc/krb5.conf <<EOF
[libdefaults]
    default_realm = ${REALM}
    dns_lookup_realm = false
    dns_lookup_kdc = false
    rdns = false
    forwardable = yes
    ticket_lifetime = 1d
[realms]
    ${REALM} = {
        kdc = 127.0.0.1
        admin_server = 127.0.0.1
    }
[domain_realm]
    .${ZONE} = ${REALM}
    ${ZONE} = ${REALM}
EOF
T "krb5.conf" cat /etc/krb5.conf

SEC "3. start samba AD DC and wait for LDAP/DNS/KDC"
nohup /usr/sbin/samba -D >/tmp/l15-samba-start.log 2>&1 &
for i in $(seq 1 90); do
  ok=1
  for p in 389 53 88; do (echo > /dev/tcp/127.0.0.1/$p) 2>/dev/null || ok=0; done
  if [ "$ok" = 1 ]; then echo "READY after ${i}s"; break; fi
  sleep 1
done
T "port listeners" bash -c "ss -lntup 2>/dev/null | grep -E ':(53|88|389|445|464) ' || echo none"
T "samba start log" cat /tmp/l15-samba-start.log

SEC "4. domain baseline + default records"
T "domain info" samba-tool domain info 127.0.0.1 -U "Administrator%${ADMINPW}"
T "domain level" samba-tool domain level show -U "Administrator%${ADMINPW}"
T "dns zonelist" samba-tool dns zonelist 127.0.0.1 -U "Administrator%${ADMINPW}"
T "dig apex A/SOA/NS" bash -c "dig +noall +answer @127.0.0.1 ${ZONE} A; dig +noall +answer @127.0.0.1 ${ZONE} SOA; dig +noall +answer @127.0.0.1 ${ZONE} NS"
T "dig dc A" bash -c "dig +noall +answer @127.0.0.1 ${DCFQDN} A"
T "dns query apex A (admin)" samba-tool dns query 127.0.0.1 "$ZONE" @ A -U "Administrator%${ADMINPW}"
T "dns query dc A (admin)" samba-tool dns query 127.0.0.1 "$ZONE" "$DCHOST" A -U "Administrator%${ADMINPW}"
T "dns query apex ALL (admin)" samba-tool dns query 127.0.0.1 "$ZONE" @ ALL -U "Administrator%${ADMINPW}"
T "dns zoneinfo (best-effort)" samba-tool dns zoneinfo 127.0.0.1 "$ZONE" -U "Administrator%${ADMINPW}"

SEC "5. ordinary users alice, bob (admin fixture)"
T "user create alice" samba-tool user create alice "$ALICEPW" -U "Administrator%${ADMINPW}"
T "user create bob" samba-tool user create bob "$BOBPW" -U "Administrator%${ADMINPW}"
T "user list" samba-tool user list -U "Administrator%${ADMINPW}"
T "alice objectSid" ldbsearch -H ldap://127.0.0.1 -U "Administrator%${ADMINPW}" -b "$BASEDN" "(sAMAccountName=alice)" objectSid sAMAccountName

SEC "6. DEFAULT CAPABILITY INVARIANT: ms-DS-MachineAccountQuota"
T "quota read (admin)" ldbsearch -H ldap://127.0.0.1 -U "Administrator%${ADMINPW}" -b "$BASEDN" -s base ms-DS-MachineAccountQuota
T "quota read (alice)" ldbsearch -H ldap://127.0.0.1 -U "alice%${ALICEPW}" -b "$BASEDN" -s base ms-DS-MachineAccountQuota

SEC "7. RAW default ACLs (SDDL) + DC account SPNs + dnsNode inventory"
T "dns node inventory" ldbsearch -H ldap://127.0.0.1 -U "Administrator%${ADMINPW}" -b "CN=MicrosoftDNS,${DNSDN}" "(objectClass=dnsNode)" name
T "DC machine objectSid/SPNs" ldbsearch -H ldap://127.0.0.1 -U "Administrator%${ADMINPW}" -b "$BASEDN" "(sAMAccountName=${DCSAM})" objectSid dNSHostName servicePrincipalName
SDDL "DC=${ZONE},CN=MicrosoftDNS,${DNSDN}"
SDDL "DC=@,DC=${ZONE},CN=MicrosoftDNS,${DNSDN}"
SDDL "DC=${DCHOST},DC=${ZONE},CN=MicrosoftDNS,${DNSDN}"
SDDL "CN=Computers,${BASEDN}"
SDDL "$BASEDN"
SDDL "OU=Domain Controllers,${BASEDN}"

SEC "8. CONTROL: unsigned dynamic update must be refused on the default zone (secure-only evidence)"
cat > /tmp/l15-ns-unsigned.txt <<EOF
server ${DCFQDN}
update add l15unsigned.${ZONE} 300 A 10.55.0.201
send
EOF
T "unsigned nsupdate (no -g)" nsupdate -v /tmp/l15-ns-unsigned.txt
T "verify unsigned record absent" bash -c "dig +noall +answer @127.0.0.1 l15unsigned.${ZONE} A; echo ---; samba-tool dns query 127.0.0.1 ${ZONE} l15unsigned A -U 'Administrator%${ADMINPW}'"

SEC "9. alice TGT + GSS-TSIG secure dynamic update capability"
export KRB5_CONFIG=/etc/krb5.conf
export KRB5CCNAME=/tmp/l15-alice.cc
rm -f /tmp/l15-alice.cc
printf '%s' "$ALICEPW" | kinit "alice@${REALM}" 2>&1; echo "[kinit alice rc=$?]"
T "klist alice" klist
T "alice service ticket for DNS/DC (does the acceptor SPN exist?)" kvno "DNS/${DCFQDN}@${REALM}"

SEC "9a. POSITIVE CONTROL: alice creates a NEW name in the zone"
cat > /tmp/l15-ns-alice-new.txt <<EOF
server ${DCFQDN}
update add al15alice.${ZONE} 300 A 10.55.0.77
send
EOF
T "alice GSS nsupdate new name" nsupdate -v -g /tmp/l15-ns-alice-new.txt
T "verify alice new name (dig admin-independent)" bash -c "dig +noall +answer @127.0.0.1 al15alice.${ZONE} A"
T "verify via admin dns query" samba-tool dns query 127.0.0.1 "$ZONE" al15alice A -U "Administrator%${ADMINPW}"
SDDL "DC=al15alice,DC=${ZONE},CN=MicrosoftDNS,${DNSDN}"

SEC "9b. DECISIVE: can alice create/modify the APP-TARGET name at the zone apex?"
cat > /tmp/l15-ns-alice-apex.txt <<EOF
server ${DCFQDN}
update add ${ZONE} 300 A 10.55.0.66
send
EOF
T "alice GSS nsupdate ADD apex A" nsupdate -v -g /tmp/l15-ns-alice-apex.txt
cat > /tmp/l15-ns-alice-apex-del.txt <<EOF
server ${DCFQDN}
update delete ${ZONE} A
send
EOF
T "alice GSS nsupdate DELETE apex A" nsupdate -v -g /tmp/l15-ns-alice-apex-del.txt
T "apex A after alice attempts" bash -c "dig +noall +answer @127.0.0.1 ${ZONE} A"

SEC "9c. can alice modify the DC's OWN host record?"
cat > /tmp/l15-ns-alice-dc.txt <<EOF
server ${DCFQDN}
update add ${DCFQDN} 300 A 10.55.0.88
send
EOF
T "alice GSS nsupdate modify DC host A" nsupdate -v -g /tmp/l15-ns-alice-dc.txt
T "dc A after alice attempt" bash -c "dig +noall +answer @127.0.0.1 ${DCFQDN} A"

SEC "9d. wildcard/subdomain record capability (alice)"
cat > /tmp/l15-ns-alice-wild.txt <<EOF
server ${DCFQDN}
update add *.${ZONE} 300 A 10.55.0.66
send
EOF
T "alice GSS nsupdate wildcard A" nsupdate -v -g /tmp/l15-ns-alice-wild.txt
T "wildcard verify" bash -c "dig +noall +answer @127.0.0.1 anything.${ZONE} A"

SEC "10. CONTROL: bob cannot modify alice-owned record (ownership boundary)"
export KRB5CCNAME=/tmp/l15-bob.cc
rm -f /tmp/l15-bob.cc
printf '%s' "$BOBPW" | kinit "bob@${REALM}" 2>&1; echo "[kinit bob rc=$?]"
cat > /tmp/l15-ns-bob-alice.txt <<EOF
server ${DCFQDN}
update add al15alice.${ZONE} 300 A 10.55.0.99
send
EOF
T "bob GSS nsupdate modify alice record" nsupdate -v -g /tmp/l15-ns-bob-alice.txt
T "alice record after bob attempt" bash -c "dig +noall +answer @127.0.0.1 al15alice.${ZONE} A"
cat > /tmp/l15-ns-bob-apex.txt <<EOF
server ${DCFQDN}
update add ${ZONE} 300 A 10.55.0.66
send
EOF
T "bob GSS nsupdate apex A" nsupdate -v -g /tmp/l15-ns-bob-apex.txt

SEC "11. reverse zone (PTR) defaults: admin creates a reverse zone as a standard deployment would"
T "zonecreate reverse 0.55.10.in-addr.arpa" samba-tool dns zonecreate 127.0.0.1 0.55.10.in-addr.arpa -U "Administrator%${ADMINPW}"
SDDL "DC=0.55.10.in-addr.arpa,CN=MicrosoftDNS,${DNSDN}"
export KRB5CCNAME=/tmp/l15-alice.cc
SEC "11a. alice PTR create"
cat > /tmp/l15-ns-alice-ptr.txt <<EOF
server ${DCFQDN}
update add 77.0.55.10.in-addr.arpa 300 PTR al15alice.${ZONE}.
send
EOF
T "alice GSS nsupdate PTR add" nsupdate -v -g /tmp/l15-ns-alice-ptr.txt
T "verify ptr" bash -c "dig +noall +answer @127.0.0.1 -x 10.55.0.77"
SEC "11b. control: admin-owned PTR cannot be overwritten by alice"
export KRB5CCNAME=/tmp/l15-admin.cc
rm -f /tmp/l15-admin.cc
printf '%s' "$ADMINPW" | kinit "Administrator@${REALM}" 2>&1; echo "[kinit admin rc=$?]"
cat > /tmp/l15-ns-admin-ptr.txt <<EOF
server ${DCFQDN}
update add 88.0.55.10.in-addr.arpa 300 PTR ${DCFQDN}.
send
EOF
T "admin GSS nsupdate PTR add" nsupdate -v -g /tmp/l15-ns-admin-ptr.txt
export KRB5CCNAME=/tmp/l15-alice.cc
cat > /tmp/l15-ns-alice-ptr2.txt <<EOF
server ${DCFQDN}
update add 88.0.55.10.in-addr.arpa 300 PTR al15alice.${ZONE}.
send
EOF
T "alice GSS nsupdate overwrite admin PTR" nsupdate -v -g /tmp/l15-ns-alice-ptr2.txt
T "ptr 88 after alice attempt" bash -c "dig +noall +answer @127.0.0.1 -x 10.55.0.88"

SEC "12. computer-account creation as alice: direct LDAP path (non-quota path)"
unset KRB5CCNAME
T "alice LDAP computer create" samba-tool computer create 'AL15LDAP$' -H ldap://127.0.0.1 -U "alice%${ALICEPW}"
SEC "12b. computer-account creation as alice: authentic SAMR path governed by machine quota"
cat > /tmp/l15-samr.py <<'PYEOF'
import sys
try:
    from impacket.dcerpc.v5 import samr, transport
except Exception as e:
    print('IMPACKET_IMPORT_FAIL', repr(e)); sys.exit(0)
USER, PWD, DOM, MACH = 'alice', sys.argv[1], 'LAB', 'AL15SAMR$'
r = transport.DCERPCTransportFactory(r'ncacn_np:127.0.0.1[\pipe\samr]')
r.set_credentials(USER, PWD, DOM)
try:
    r.setRemoteHost('127.0.0.1')
except Exception:
    pass
try:
    d = r.get_dce_rpc(); d.connect(); d.bind(samr.MSRPC_UUID_SAMR)
    resp = samr.hSamrConnect(d); sh = resp['ServerHandle']
    resp = samr.hSamrLookupDomainInSamServer(d, sh, DOM)
    resp = samr.hSamrOpenDomain(d, sh, domainId=resp['DomainId']); dh = resp['DomainHandle']
    try:
        resp = samr.hSamrQueryInformationDomain(d, dh, samr.DOMAIN_INFORMATION_CLASS.DomainGeneralInformation)
        print('SAMR_DOMAIN_INFO_OK', resp)
    except Exception as e:
        print('SAMR_DOMAIN_INFO_FAIL', repr(e))
    fn = getattr(samr, 'hSamrCreateUser2InDomain', None)
    try:
        if fn:
            resp = fn(d, dh, MACH, samr.USER_WORKSTATION_TRUST_ACCOUNT, samr.USER_ALL_ACCESS)
        else:
            resp = samr.hSamrCreateUserInDomain(d, dh, MACH, samr.USER_ALL_ACCESS)
        print('SAMR_CREATE_OK', MACH, str(resp))
    except Exception as e:
        print('SAMR_CREATE_FAIL', repr(e))
except Exception as e:
    print('SAMR_TRANSPORT_FAIL', repr(e))
PYEOF
python3 -m pip install --quiet --break-system-packages impacket 2>&1 | tail -3; echo "[pip rc=$?]"
T "alice SAMR machine-account create (quota path)" python3 /tmp/l15-samr.py "$ALICEPW"
T "computer inventory" ldbsearch -H ldap://127.0.0.1 -U "Administrator%${ADMINPW}" -b "$BASEDN" "(objectClass=computer)" sAMAccountName dNSHostName servicePrincipalName

SEC "13. SPN / dNSHostName write capability as ordinary user alice"
for MACH in 'AL15SAMR$' 'AL15LDAP$'; do
  MACHN="${MACH%\$}"
  SEC "13 ${MACH}: object ACL + alice write attempts"
  SDDL "CN=${MACHN},CN=Computers,${BASEDN}"
  T "alice spn add ldap/${MACHN}.${ZONE}" samba-tool spn add "ldap/${MACHN}.${ZONE}" "$MACH" -H ldap://127.0.0.1 -U "alice%${ALICEPW}"
  T "alice spn add ldap/${ZONE} (APP-TARGET SPN)" samba-tool spn add "ldap/${ZONE}" "$MACH" -H ldap://127.0.0.1 -U "alice%${ALICEPW}"
  T "alice spn list ${MACH}" samba-tool spn list "$MACH" -H ldap://127.0.0.1 -U "alice%${ALICEPW}"
  T "bob spn add on ${MACH} (denied control)" samba-tool spn add "ldap/bobspn.${ZONE}" "$MACH" -H ldap://127.0.0.1 -U "bob%${BOBPW}"
done
cat > /tmp/l15-mod-dnshostname.txt <<EOF
dn: CN=AL15SAMR,CN=Computers,${BASEDN}
changetype: modify
replace: dNSHostName
dNSHostName: ${ZONE}
-
EOF
T "alice write dNSHostName of owned computer" ldbmodify -H ldap://127.0.0.1 -U "alice%${ALICEPW}" /tmp/l15-mod-dnshostname.txt
T "read back AL15SAMR" ldbsearch -H ldap://127.0.0.1 -U "Administrator%${ADMINPW}" -b "$BASEDN" "(sAMAccountName=AL15SAMR\$)" dNSHostName servicePrincipalName

SEC "14. observed state markers at end (cross-check against raw evidence above)"
echo "L15_DONE $(ts)"
T "apex A final" bash -c "dig +short @127.0.0.1 ${ZONE} A"
T "alice record final" bash -c "dig +short @127.0.0.1 al15alice.${ZONE} A"
T "wildcard answer final" bash -c "dig +short @127.0.0.1 anything.${ZONE} A"
T "all computers final" bash -c "ldbsearch -H ldap://127.0.0.1 -U 'Administrator%${ADMINPW}' -b '$BASEDN' '(objectClass=computer)' sAMAccountName servicePrincipalName | head -40"

SEC "15. teardown"
systemctl stop samba-ad-dc 2>/dev/null || true
pkill -f '/usr/sbin/samba' 2>/dev/null || true
chmod -R a+rX "$EVID" 2>/dev/null || true
echo "EVIDENCE:"; ls -la "$EVID"
