#!/usr/bin/env bash
# E21 Q26: inspect stock Ubuntu PAM service stacks after emptying common-auth.
# Inert local lab inside a disposable official .NET 11 SDK image on an Aeora runner.
set -euxo pipefail

OUT=/lab/out/ubuntu-pam
mkdir -p "$OUT"
exec > >(tee "$OUT/run.log") 2>&1

echo "== host =="
uname -a
cat /etc/os-release
id

apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq gcc libpam0g-dev >/dev/null

id e21attacker >/dev/null 2>&1 || useradd -m -u 1001 -s /bin/bash e21attacker
id e21attacker

echo "== stock PAM files =="
for f in /etc/pam.d/login /etc/pam.d/remote /etc/pam.d/common-auth /etc/pam.d/common-account /etc/pam.d/common-session /etc/pam.d/su /etc/pam.d/lightdm /etc/pam.d/gdm-password /etc/pam.d/polkit-1 /etc/pam.d/sshd /etc/pam.d/sudo; do
  if [ -f "$f" ]; then
    echo "=== $f ==="
    cat "$f"
  else
    echo "=== $f absent ==="
  fi
done | tee "$OUT/pam-configs.txt"

gcc -O2 -Wall -o "$OUT/pamcheck" /lab/pamcheck.c -lpam
ls -l "$OUT/pamcheck"
cp -a /etc/pam.d/common-auth "$OUT/common-auth.stock"
cp -a /etc/pam.d/common-account "$OUT/common-account.stock"

restore_pam() {
  [ -f "$OUT/common-auth.stock" ] && cp -a "$OUT/common-auth.stock" /etc/pam.d/common-auth || true
  [ -f "$OUT/common-account.stock" ] && cp -a "$OUT/common-account.stock" /etc/pam.d/common-account || true
}
trap restore_pam EXIT

run_pamcheck() {
  local label="$1" service="$2" user="$3" tty="${4:-}"
  if [ -n "$tty" ]; then
    timeout 20 runuser -u e21attacker -- env PAMCHECK_TTY="$tty" "$OUT/pamcheck" "$service" "$user" > "$OUT/pam-${label}.txt" 2>&1 || true
  else
    timeout 20 runuser -u e21attacker -- "$OUT/pamcheck" "$service" "$user" > "$OUT/pam-${label}.txt" 2>&1 || true
  fi
  cat "$OUT/pam-${label}.txt"
  local auth acct
  auth="$(awk '/^PAM_AUTHENTICATE / {split($2,a,"="); print a[2]; exit}' "$OUT/pam-${label}.txt")"
  acct="$(awk '/^PAM_ACCT_MGMT / {split($2,a,"="); print a[2]; exit}' "$OUT/pam-${label}.txt")"
  echo "PAMCHECK_${label}_AUTH_RC=${auth:-missing}" | tee -a "$OUT/pam-results.txt"
  echo "PAMCHECK_${label}_ACCT_RC=${acct:-missing}" | tee -a "$OUT/pam-results.txt"
}

echo "== baseline with intact common-auth =="
run_pamcheck baseline_login login root
run_pamcheck baseline_login_tty1 login root /dev/tty1
run_pamcheck baseline_su su root

if [ ! -f /etc/pam.d/login ]; then
  echo "E21_Q26_UBUNTU_LOGIN_PAM=ABSENT"
  exit 0
fi

echo "== empty common-auth (root truncation simulation) =="
: > /etc/pam.d/common-auth
run_pamcheck after_login login root
run_pamcheck after_login_tty1 login root /dev/tty1
run_pamcheck after_su su root

echo "== restore common-auth and verify baseline =="
restore_pam
run_pamcheck restored_login login root
run_pamcheck restored_login_tty1 login root /dev/tty1

echo "== Summary =="
echo "E21_Q26_UBUNTU_PAM_IMAGE=mcr.microsoft.com/dotnet/sdk:11.0.101"
echo "E21_Q26_UBUNTU_PAM_LOGIN_TESTED=YES"
