#!/usr/bin/env bash
# Trust a local development TLS CA ONLY inside a dedicated test-browser HOME.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
test_home="$PWD/state/browser-home"
root="$PWD/state/tls-data/caddy/pki/authorities/local/root.crt"
certutil="${CERTUTIL:-certutil}"
test -f "$root" || { echo "Start the local Caddy HTTPS service first."; exit 1; }
mkdir -p "$test_home/.pki/nssdb" "$test_home/.local/share/pki"
if ! test -f "$test_home/.pki/nssdb/cert9.db"; then
  "$certutil" -N -d "sql:$test_home/.pki/nssdb" --empty-password
fi
# Chromium versions use either location; neither is the owner's normal trust DB.
if ! test -e "$test_home/.local/share/pki/nssdb"; then
  ln -s "$test_home/.pki/nssdb" "$test_home/.local/share/pki/nssdb"
fi
"$certutil" -A -d "sql:$test_home/.pki/nssdb" \
  -n "KhataSeal isolated development TLS trust" -t "C,," -i "$root"
# Needed only on minimal hosts where fonts are installed per user.
if test -d "$HOME/.local/share/fonts" && ! test -e "$test_home/.local/share/fonts"; then
  ln -s "$HOME/.local/share/fonts" "$test_home/.local/share/fonts"
fi
openssl x509 -in "$root" -noout -fingerprint -sha256
printf 'Dedicated test HOME: %s\nNo system or normal-user CA trust was changed.\n' "$test_home"
