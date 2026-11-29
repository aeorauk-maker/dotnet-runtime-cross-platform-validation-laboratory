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
DCIP=""

ts(){ date -u +%Y-%m-%dT%H:%M:%SZ; }
SEC(){ echo; echo "===================== ${*} @ $(ts) ====================="; }
T(){ local d="$1"; shift; echo; echo "### ${d}"; echo "\$ $*"; "$@" 2>&1; echo "[rc=$?]"; }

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
T "hosts entry (pre-provision)" grep -E "$DCHOST" /etc/hosts
for svc in smbd nmbd winbind samba-ad-dc; do systemctl stop "$svc" 2>/dev/null || true; systemctl mask "$svc" 2>/dev/null || true; done
rm -rf /var/lib/samba /var/cache/samba /etc/samba/smb.conf
mkdir -p /var/lib/samba/private /var/lib/samba/sysvol /var/lib/samba/state /var/cache/samba /run/samba
T "installed samba binaries" bash -c "dpkg -L samba 2>/dev/null | grep -E '/(sbin|bin)/'; echo ---; command -v samba || true; echo ---; samba --version 2>&1 | tail -2"
T "port 53/88 listeners after package-service stop" bash -c "ss -lntup 2>/dev/null | grep -E ':(53|88) ' || echo none"

SEC "2. provision isolated AD domain (Samba AD-equivalent; default provisioning templates)"
echo; echo "### samba-tool domain provision"
set -o pipefail
samba-tool domain provision --realm="$REALM" --domain="$DOMAIN" --server-role=dc --dns-backend=SAMBA_INTERNAL --adminpass="$ADMINPW" --option="dns forwarder=8.8.8.8" 2>&1 | tee /tmp/l15-provision.log
echo "[provision rc=$?]"
T "sam.ldb present" ls -la /var/lib/samba/private/sam.ldb
T "provision log" cat /tmp/l15-provision.log

SEC "2b. DC IP + local Kerberos client config (no global resolver change)"
DCIP=$(grep -o 'Using [0-9][0-9.]*' /tmp/l15-provision.log 2>/dev/null | head -1 | awk '{print $2}')
[ -n "${DCIP:-}" ] || DCIP=$(ip -4 addr show scope global 2>/dev/null | awk '/inet /{print $2}' | head -1 | cut -d/ -f1)
echo "DCIP=${DCIP}"
sed -i "/${DCHOST}/d" /etc/hosts 2>/dev/null
printf '%s %s %s\n' "$DCIP" "$DCFQDN" "$DCHOST" >> /etc/hosts
T "hosts entry (final)" grep -E "$DCHOST" /etc/hosts
cat > /etc/krb5.conf <<KEOF
[libdefaults]
    default_realm = ${REALM}
    dns_lookup_realm = false
    dns_lookup_kdc = false
    rdns = false
    forwardable = yes
    ticket_lifetime = 1d
[realms]
    ${REALM} = {
        kdc = ${DCIP}
        admin_server = ${DCIP}
    }
[domain_realm]
    .${ZONE} = ${REALM}
    ${ZONE} = ${REALM}
KEOF
T "krb5.conf" cat /etc/krb5.conf

SEC "2c. force AD services onto the IPv4 DC address (disposable lab; records sysctl state)"
T "ipv6 bindv6only before" cat /proc/sys/net/ipv6/bindv6only
sysctl -w net.ipv6.bindv6only=0 2>&1; echo "[sysctl rc=$?]"
DCPREFIX=$(ip -o -4 addr show 2>/dev/null | grep -F " ${DCIP}/" | awk '{print $4}' | head -1)
[ -n "${DCPREFIX:-}" ] || DCPREFIX="${DCIP}/24"
awk -v ifs="	interfaces = 127.0.0.1/8 ${DCPREFIX}
	bind interfaces only = yes" '/^\[global\]/{print; print ifs; next} {print}' /etc/samba/smb.conf > /tmp/l15-smb.conf && cp /tmp/l15-smb.conf /etc/samba/smb.conf
T "smb.conf (patched)" cat /etc/samba/smb.conf

SEC "3. locate + start samba AD DC, wait for LDAP/DNS/KDC on DC IP"
SAMBABIN=""
for c in /usr/sbin/samba /usr/bin/samba /usr/lib/samba/samba /usr/local/sbin/samba; do [ -x "$c" ] && SAMBABIN="$c" && break; done
echo "SAMBABIN=${SAMBABIN:-NONE}"
if [ -n "$SAMBABIN" ]; then nohup "$SAMBABIN" -D >/tmp/l15-samba-start.log 2>&1 & fi
for i in $(seq 1 60); do
  ok=1
  for p in 389 53 88; do (echo > /dev/tcp/"$DCIP"/$p) 2>/dev/null || ok=0; done
  if [ "$ok" = 1 ]; then echo "READY after ${i}s"; break; fi
  sleep 1
done
T "port listeners" bash -c "ss -lntup 2>/dev/null | grep -E ':(53|88|389|445|464) ' || echo none"
T "samba start log" cat /tmp/l15-samba-start.log

SEC "3b. raw admin-side reads through local sam.ldb (root fixture access, no network identity)"
T "ms-DS-MachineAccountQuota (local sam.ldb)" ldbsearch -H /var/lib/samba/private/sam.ldb -b "$BASEDN" -s base ms-DS-MachineAccountQuota
T "DC machine objectSid/SPNs (local sam.ldb)" ldbsearch -H /var/lib/samba/private/sam.ldb -b "$BASEDN" "(sAMAccountName=${DCSAM})" objectSid dNSHostName servicePrincipalName
T "dnsZone objects (local sam.ldb, cross-ncs)" ldbsearch -H /var/lib/samba/private/sam.ldb --cross-ncs -b "CN=MicrosoftDNS,${DNSDN}" "(objectClass=dnsZone)" name
T "dnsNode inventory (local sam.ldb, cross-ncs)" ldbsearch -H /var/lib/samba/private/sam.ldb --cross-ncs -b "CN=MicrosoftDNS,${DNSDN}" "(objectClass=dnsNode)" name
T "domain object (local sam.ldb)" ldbsearch -H /var/lib/samba/private/sam.ldb -b "$BASEDN" -s base name objectSid

SEC "4. DNS baseline + default records (authoritative server = DC IP)"
T "dig apex A/SOA/NS" bash -c "dig +noall +answer @${DCIP} ${ZONE} A; dig +noall +answer @${DCIP} ${ZONE} SOA; dig +noall +answer @${DCIP} ${ZONE} NS"
T "dig dc A" bash -c "dig +noall +answer @${DCIP} ${DCFQDN} A"
T "dns zonelist" samba-tool dns zonelist "$DCIP" -U "Administrator%${ADMINPW}"
T "dns query apex A" samba-tool dns query "$DCIP" "$ZONE" @ A -U "Administrator%${ADMINPW}"
T "dns query apex ALL" samba-tool dns query "$DCIP" "$ZONE" @ ALL -U "Administrator%${ADMINPW}"
T "dns query dc A" samba-tool dns query "$DCIP" "$ZONE" "$DCHOST" A -U "Administrator%${ADMINPW}"
T "dns zoneinfo" samba-tool dns zoneinfo "$DCIP" "$ZONE" -U "Administrator%${ADMINPW}"

SEC "5. ordinary users alice, bob (admin fixture)"
T "user create alice" samba-tool user create alice "$ALICEPW" -U "Administrator%${ADMINPW}"
T "user create bob" samba-tool user create bob "$BOBPW" -U "Administrator%${ADMINPW}"
T "user list" samba-tool user list -U "Administrator%${ADMINPW}"
T "alice objectSid (local sam.ldb)" ldbsearch -H /var/lib/samba/private/sam.ldb -b "$BASEDN" "(sAMAccountName=alice)" objectSid sAMAccountName

SEC "6. RAW default ACLs (SDDL) for zone, apex node, DC host node, Computers container, domain root"
DNZONE="DC=${ZONE},CN=MicrosoftDNS,${DNSDN}"
DNAPEX="DC=@,DC=${ZONE},CN=MicrosoftDNS,${DNSDN}"
DNHOST="DC=${DCHOST},DC=${ZONE},CN=MicrosoftDNS,${DNSDN}"
T "samba-tool dsacl get dnsZone" samba-tool dsacl get --objectdn="$DNZONE" -H "ldap://${DCIP}" -U "Administrator%${ADMINPW}"
T "samba-tool dsacl get apex node" samba-tool dsacl get --objectdn="$DNAPEX" -H "ldap://${DCIP}" -U "Administrator%${ADMINPW}"
T "samba-tool dsacl get dc host node" samba-tool dsacl get --objectdn="$DNHOST" -H "ldap://${DCIP}" -U "Administrator%${ADMINPW}"
T "samba-tool dsacl get Computers" samba-tool dsacl get --objectdn="CN=Computers,${BASEDN}" -H "ldap://${DCIP}" -U "Administrator%${ADMINPW}"
T "samba-tool dsacl get domain root" samba-tool dsacl get --objectdn="$BASEDN" -H "ldap://${DCIP}" -U "Administrator%${ADMINPW}"

SEC "7. CONTROL: unsigned dynamic update must be refused on the default zone (secure-only evidence)"
cat > /tmp/l15-ns-unsigned.txt <<NEOF
server ${DCFQDN}
update add l15unsigned.${ZONE} 300 A 10.55.0.201
send
NEOF
T "unsigned nsupdate (no -g)" nsupdate -v /tmp/l15-ns-unsigned.txt
T "verify unsigned record absent" bash -c "dig +noall +answer @${DCIP} l15unsigned.${ZONE} A; echo ---; samba-tool dns query ${DCIP} ${ZONE} l15unsigned A -U 'Administrator%${ADMINPW}'"

SEC "8. alice TGT + GSS-TSIG secure dynamic update capability"
export KRB5_CONFIG=/etc/krb5.conf
export KRB5CCNAME=/tmp/l15-alice.cc
rm -f /tmp/l15-alice.cc
printf '%s' "$ALICEPW" | kinit "alice@${REALM}" 2>&1; echo "[kinit alice rc=$?]"
T "klist alice" klist
T "kvno DNS/DC (GSS-TSIG acceptor SPN present?)" kvno "DNS/${DCFQDN}@${REALM}"
if ! klist -s 2>/dev/null; then echo "WARN alice has no TGT"; fi

SEC "8a. GSS-TSIG acceptor fixture check; if the DNS SPN is absent from the DC account add it (admin fixture) and log it"
if ! kvno "DNS/${DCFQDN}@${REALM}" >/dev/null 2>&1; then
  echo "adding fixture SPN dns/${DCFQDN} to ${DCSAM}"
  T "admin spn add dns/ fixture" samba-tool spn add "dns/${DCFQDN}" "$DCSAM" -H "ldap://${DCIP}" -U "Administrator%${ADMINPW}"
  export KRB5CCNAME=/tmp/l15-alice.cc
  kvno "DNS/${DCFQDN}@${REALM}" 2>&1; echo "[kvno retry rc=$?]"
fi

SEC "9a. POSITIVE CONTROL: alice creates a NEW name in the zone"
cat > /tmp/l15-ns-alice-new.txt <<NEOF
server ${DCFQDN}
update add al15alice.${ZONE} 300 A 10.55.0.77
send
NEOF
T "alice GSS nsupdate new name" nsupdate -v -g /tmp/l15-ns-alice-new.txt
T "verify alice new name" bash -c "dig +noall +answer @${DCIP} al15alice.${ZONE} A"
T "admin query alice record" samba-tool dns query "$DCIP" "$ZONE" al15alice A -U "Administrator%${ADMINPW}"
T "SDDL alice-created dnsNode" samba-tool dsacl get --objectdn="DC=al15alice,DC=${ZONE},CN=MicrosoftDNS,${DNSDN}" -H "ldap://${DCIP}" -U "Administrator%${ADMINPW}"

SEC "9b. DECISIVE: can alice create/modify the APP-TARGET name at the zone apex?"
cat > /tmp/l15-ns-alice-apex.txt <<NEOF
server ${DCFQDN}
update add ${ZONE} 300 A 10.55.0.66
send
NEOF
T "alice GSS nsupdate ADD apex A" nsupdate -v -g /tmp/l15-ns-alice-apex.txt
cat > /tmp/l15-ns-alice-apex-del.txt <<NEOF
server ${DCFQDN}
update delete ${ZONE} A
send
NEOF
T "alice GSS nsupdate DELETE apex A" nsupdate -v -g /tmp/l15-ns-alice-apex-del.txt
T "apex A after alice attempts" bash -c "dig +noall +answer @${DCIP} ${ZONE} A"

SEC "9b2. one-factor: with the apex A RRset removed by admin, can alice create the record on the pre-existing apex node?"
APEXIPS=$(samba-tool dns query "$DCIP" "$ZONE" @ A -U "Administrator%${ADMINPW}" 2>/dev/null | grep -oE 'A: [0-9.]+' | awk '{print $2}')
echo "apex A values to remove: ${APEXIPS:-none}"
for ip in $APEXIPS; do T "admin delete apex A ${ip}" samba-tool dns delete "$DCIP" "$ZONE" @ A "$ip" -U "Administrator%${ADMINPW}"; done
T "apex A after admin delete" bash -c "dig +noall +answer @${DCIP} ${ZONE} A; samba-tool dns query ${DCIP} ${ZONE} @ A -U 'Administrator%${ADMINPW}'"
T "alice GSS nsupdate ADD apex A (node exists, no A RRset)" nsupdate -v -g /tmp/l15-ns-alice-apex.txt
T "apex A after alice create-on-existing-node attempt" bash -c "dig +noall +answer @${DCIP} ${ZONE} A"
for ip in $APEXIPS; do T "admin restore apex A ${ip}" samba-tool dns add "$DCIP" "$ZONE" @ A "$ip" -U "Administrator%${ADMINPW}"; done
T "apex A after admin restore" bash -c "dig +noall +answer @${DCIP} ${ZONE} A"

SEC "9c. can alice modify the DC's OWN host record?"
cat > /tmp/l15-ns-alice-dc.txt <<NEOF
server ${DCFQDN}
update add ${DCFQDN} 300 A 10.55.0.88
send
NEOF
T "alice GSS nsupdate modify DC host A" nsupdate -v -g /tmp/l15-ns-alice-dc.txt
T "dc A after alice attempt" bash -c "dig +noall +answer @${DCIP} ${DCFQDN} A"

SEC "9d. wildcard/subdomain record capability (alice)"
cat > /tmp/l15-ns-alice-wild.txt <<NEOF
server ${DCFQDN}
update add *.${ZONE} 300 A 10.55.0.66
send
NEOF
T "alice GSS nsupdate wildcard A" nsupdate -v -g /tmp/l15-ns-alice-wild.txt
T "wildcard verify" bash -c "dig +noall +answer @${DCIP} anything.${ZONE} A"

SEC "10. CONTROL: bob cannot modify alice-owned record (ownership boundary)"
export KRB5CCNAME=/tmp/l15-bob.cc
rm -f /tmp/l15-bob.cc
printf '%s' "$BOBPW" | kinit "bob@${REALM}" 2>&1; echo "[kinit bob rc=$?]"
cat > /tmp/l15-ns-bob-alice.txt <<NEOF
server ${DCFQDN}
update add al15alice.${ZONE} 300 A 10.55.0.99
send
NEOF
T "bob GSS nsupdate modify alice record" nsupdate -v -g /tmp/l15-ns-bob-alice.txt
T "alice record after bob attempt" bash -c "dig +noall +answer @${DCIP} al15alice.${ZONE} A"
cat > /tmp/l15-ns-bob-apex.txt <<NEOF
server ${DCFQDN}
update add ${ZONE} 300 A 10.55.0.66
send
NEOF
T "bob GSS nsupdate apex A" nsupdate -v -g /tmp/l15-ns-bob-apex.txt

SEC "11. reverse zone (PTR) defaults: admin creates a reverse zone as a standard deployment would"
T "zonecreate reverse 0.55.10.in-addr.arpa" samba-tool dns zonecreate "$DCIP" 0.55.10.in-addr.arpa -U "Administrator%${ADMINPW}"
T "SDDL reverse zone" samba-tool dsacl get --objectdn="DC=0.55.10.in-addr.arpa,CN=MicrosoftDNS,${DNSDN}" -H "ldap://${DCIP}" -U "Administrator%${ADMINPW}"
export KRB5CCNAME=/tmp/l15-alice.cc
SEC "11a. alice PTR create"
cat > /tmp/l15-ns-alice-ptr.txt <<NEOF
server ${DCFQDN}
update add 77.0.55.10.in-addr.arpa 300 PTR al15alice.${ZONE}.
send
NEOF
T "alice GSS nsupdate PTR add" nsupdate -v -g /tmp/l15-ns-alice-ptr.txt
T "verify ptr" bash -c "dig +noall +answer @${DCIP} -x 10.55.0.77"
SEC "11b. control: admin-owned PTR cannot be overwritten by alice"
export KRB5CCNAME=/tmp/l15-admin.cc
rm -f /tmp/l15-admin.cc
printf '%s' "$ADMINPW" | kinit "Administrator@${REALM}" 2>&1; echo "[kinit admin rc=$?]"
cat > /tmp/l15-ns-admin-ptr.txt <<NEOF
server ${DCFQDN}
update add 88.0.55.10.in-addr.arpa 300 PTR ${DCFQDN}.
send
NEOF
T "admin GSS nsupdate PTR add" nsupdate -v -g /tmp/l15-ns-admin-ptr.txt
export KRB5CCNAME=/tmp/l15-alice.cc
cat > /tmp/l15-ns-alice-ptr2.txt <<NEOF
server ${DCFQDN}
update add 88.0.55.10.in-addr.arpa 300 PTR al15alice.${ZONE}.
send
NEOF
T "alice GSS nsupdate overwrite admin PTR" nsupdate -v -g /tmp/l15-ns-alice-ptr2.txt
T "ptr 88 after alice attempt" bash -c "dig +noall +answer @${DCIP} -x 10.55.0.88"

SEC "12. computer-account creation as alice: direct LDAP path (non-quota path)"
unset KRB5CCNAME
T "alice LDAP computer create" samba-tool computer create 'AL15LDAP$' -H "ldap://${DCIP}" -U "alice%${ALICEPW}"
SEC "12b. computer-account creation as alice: authentic SAMR path governed by machine quota"
cat > /tmp/l15-samr.py <<PYEOF
import sys
try:
    from impacket.dcerpc.v5 import samr, transport
except Exception as e:
    print('IMPACKET_IMPORT_FAIL', repr(e)); sys.exit(0)
USER, PWD, DOM, MACH = 'alice', sys.argv[1], 'LAB', 'AL15SAMR$'
r = transport.DCERPCTransportFactory(r'ncacn_np:${DCIP}[\pipe\samr]')
r.set_credentials(USER, PWD, DOM)
try:
    r.setRemoteHost('${DCIP}')
except Exception:
    pass
try:
    d = r.get_dce_rpc(); d.connect(); d.bind(samr.MSRPC_UUID_SAMR)
    resp = samr.hSamrConnect(d); sh = resp['ServerHandle']
    resp = samr.hSamrLookupDomainInSamServer(d, sh, DOM)
    resp = samr.hSamrOpenDomain(d, sh, domainId=resp['DomainId']); dh = resp['DomainHandle']
    fn = getattr(samr, 'hSamrCreateUser2InDomain', None)
    try:
        if fn:
            resp = fn(d, dh, MACH, samr.USER_WORKSTATION_TRUST_ACCOUNT, samr.USER_ALL_ACCESS)
        else:
            resp = samr.hSamrCreateUserInDomain(d, dh, MACH, samr.USER_ALL_ACCESS)
        print('SAMR_CREATE_OK', MACH)
    except Exception as e:
        print('SAMR_CREATE_FAIL', repr(e))
except Exception as e:
    print('SAMR_TRANSPORT_FAIL', repr(e))
PYEOF
python3 -m pip install --quiet --break-system-packages impacket 2>&1 | tail -3; echo "[pip rc=$?]"
T "alice SAMR machine-account create (quota path)" python3 /tmp/l15-samr.py "$ALICEPW"
T "computer inventory (local sam.ldb)" ldbsearch -H /var/lib/samba/private/sam.ldb -b "$BASEDN" "(objectClass=computer)" sAMAccountName dNSHostName servicePrincipalName

SEC "13. SPN position: admin-created machine fixture; machine SELF-write; ordinary-user write attempts"
unset KRB5CCNAME
T "admin computer create AL15FIX$" samba-tool computer create 'AL15FIX$' -H "ldap://${DCIP}" -U "Administrator%${ADMINPW}"
T "admin set machine account password (fixture so the machine can hold its own key)" samba-tool user setpassword 'AL15FIX$' --newpassword="$ALICEPW" -H "ldap://${DCIP}" -U "Administrator%${ADMINPW}"
MACHFIX='AL15FIX$'
MACHFIXN='AL15FIX'
cat > /tmp/l15-dnshostname.ldif <<LEOF
dn: CN=${MACHFIXN},CN=Computers,${BASEDN}
changetype: modify
replace: dNSHostName
dNSHostName: ${MACHFIXN,,}.${ZONE}
LEOF
T "admin fixture: register machine dNSHostName (what a join normally sets)" ldbmodify -H /var/lib/samba/private/sam.ldb /tmp/l15-dnshostname.ldif
T "machine object after dNSHostName" ldbsearch -H /var/lib/samba/private/sam.ldb -b "$BASEDN" "(sAMAccountName=${MACHFIX})" sAMAccountName dNSHostName
MACHFIXFQDN="${MACHFIXN,,}.${ZONE}"
T "SDDL machine fixture" samba-tool dsacl get --objectdn="CN=${MACHFIXN},CN=Computers,${BASEDN}" -H "ldap://${DCIP}" -U "Administrator%${ADMINPW}"
export KRB5CCNAME=/tmp/l15-fix.cc
rm -f /tmp/l15-fix.cc
printf '%s' "$ALICEPW" | kinit "${MACHFIX}@${REALM}" 2>&1; echo "[kinit machine rc=$?]"
T "klist machine" klist
T "machine SELF spn add ldap/${MACHFIXN,,}.${ZONE} (two-part, hostname-matching)" samba-tool spn add "ldap/${MACHFIXN,,}.${ZONE}" "$MACHFIX" -H "ldap://${DCIP}" -U "${MACHFIX}%${ALICEPW}"
T "machine SELF spn add ldap/${ZONE} (APP-TARGET SPN)" samba-tool spn add "ldap/${ZONE}" "$MACHFIX" -H "ldap://${DCIP}" -U "${MACHFIX}%${ALICEPW}"
T "machine SELF spn add ldap/elsewhere.${ZONE} (off-host)" samba-tool spn add "ldap/elsewhere.${ZONE}" "$MACHFIX" -H "ldap://${DCIP}" -U "${MACHFIX}%${ALICEPW}"
T "machine SELF spn list" samba-tool spn list "$MACHFIX" -H "ldap://${DCIP}" -U "${MACHFIX}%${ALICEPW}"
SEC "13b. ordinary-user writes on the machine fixture (deny controls)"
unset KRB5CCNAME
T "alice spn add on machine fixture" samba-tool spn add "ldap/alice.${ZONE}" "$MACHFIX" -H "ldap://${DCIP}" -U "alice%${ALICEPW}"
T "bob spn add on machine fixture" samba-tool spn add "ldap/bobspn.${ZONE}" "$MACHFIX" -H "ldap://${DCIP}" -U "bob%${BOBPW}"
T "machine SPNs final (admin read)" ldbsearch -H /var/lib/samba/private/sam.ldb -b "$BASEDN" "(sAMAccountName=${MACHFIX})" sAMAccountName dNSHostName servicePrincipalName

SEC "13c. authenticated DNS-management RPC path controls (samba-tool dns add)"
T "alice samba-tool dns add new name (RPC; deny control)" samba-tool dns add "$DCIP" "$ZONE" al15rpc A 10.55.0.123 -U "alice%${ALICEPW}"
T "alice samba-tool dns add APEX A (RPC; deny control)" samba-tool dns add "$DCIP" "$ZONE" @ A 10.55.0.126 -U "alice%${ALICEPW}"
T "alice samba-tool dns add DC-host A (RPC; deny control)" samba-tool dns add "$DCIP" "$ZONE" "$DCHOST" A 10.55.0.127 -U "alice%${ALICEPW}"
T "admin samba-tool dns add (RPC; positive control)" samba-tool dns add "$DCIP" "$ZONE" al15rpcadmin A 10.55.0.124 -U "Administrator%${ADMINPW}"
T "verify RPC records" bash -c "dig +noall +answer @${DCIP} al15rpc.${ZONE} A; dig +noall +answer @${DCIP} al15rpcadmin.${ZONE} A"

SEC "14. observed state markers at end (cross-check against raw evidence above)"
echo "L15_DONE $(ts)"
T "apex A final" bash -c "dig +short @${DCIP} ${ZONE} A"
T "alice record final" bash -c "dig +short @${DCIP} al15alice.${ZONE} A"
T "wildcard answer final" bash -c "dig +short @${DCIP} anything.${ZONE} A"
T "computers final" ldbsearch -H /var/lib/samba/private/sam.ldb -b "$BASEDN" "(objectClass=computer)" sAMAccountName servicePrincipalName

SEC "15. teardown"
systemctl stop samba-ad-dc 2>/dev/null || true
pkill -f "$SAMBABIN" 2>/dev/null || true
chmod -R a+rX "$EVID" 2>/dev/null || true
echo "EVIDENCE:"; ls -la "$EVID"
