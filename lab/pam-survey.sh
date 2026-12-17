#!/usr/bin/env bash
# E21 Q26: survey stock Fedora PAM service configs for auth/account pre-success modules.
# Inert, read-only package inspection inside a disposable Fedora 45 container on an Aeora runner.
set -euxo pipefail

OUT=/lab/out/pam-survey
mkdir -p "$OUT"
exec > >(tee "$OUT/run.log") 2>&1

dnf -y install dnf-plugins-core rpm cpio >/dev/null
rm -rf /tmp/e21-rpms /tmp/e21-extract
mkdir -p /tmp/e21-rpms /tmp/e21-extract

PACKAGES=(
  lightdm gdm sddm openssh-server sudo polkit cockpit cockpit-ws xrdp
  tigervnc-server samba dovecot vsftpd proftpd postfix cups cups-filters
  gnome-remote-desktop sssd at cronie systemd util-linux shadow-utils
)

for pkg in "${PACKAGES[@]}"; do
  if dnf -q download --destdir=/tmp/e21-rpms "$pkg" >/dev/null 2>&1; then
    echo "DOWNLOADED=$pkg" | tee -a "$OUT/packages.txt"
  else
    echo "SKIPPED=$pkg" | tee -a "$OUT/packages.txt"
  fi
done

ls -1 /tmp/e21-rpms | tee "$OUT/rpms.txt"

for rpm in /tmp/e21-rpms/*.rpm; do
  [ -f "$rpm" ] || continue
  base="$(basename "$rpm" .rpm)"
  dest="/tmp/e21-extract/$base"
  mkdir -p "$dest"
  rpm2cpio "$rpm" | (cd "$dest" && cpio -idmu --quiet) || true
  while IFS= read -r pamfile; do
    echo "=== RPM=$base PAMFILE=$pamfile ==="
    grep -n -E '^(auth|account|password|session)' "$pamfile" || true
  done < <(find "$dest" -path '*/pam.d/*' -type f 2>/dev/null)
done | tee "$OUT/pam-stacks.txt"

echo "E21_Q26_PAM_SURVEY=DONE"
