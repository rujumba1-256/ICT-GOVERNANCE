#!/usr/bin/env bash
# Creates random secrets once. Run before the first "docker compose up".
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077; mkdir -p secrets; chmod 700 secrets
[ -f secrets/admin_password.txt ] || printf 'Aa1%s' "$(openssl rand -base64 36 | tr -d '\n=+/' | cut -c1-24)" > secrets/admin_password.txt
[ -f secrets/secret_key.txt ]     || openssl rand -hex 32 > secrets/secret_key.txt
# The container user (uid 10001) must read the mounted file; the folder itself stays private (700).
chmod 644 secrets/*.txt
echo "Done. First-login password: run  cat secrets/admin_password.txt  (you must change it at first login)."
echo "After first login, blank it:     : > secrets/admin_password.txt"
