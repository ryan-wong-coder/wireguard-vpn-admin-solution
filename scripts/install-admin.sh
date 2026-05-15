#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root." >&2
  exit 1
fi

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_ROOT="${APP_ROOT:-/opt/wg-admin}"
ENV_DIR="${ENV_DIR:-/etc/wg-admin}"

install -d -m 700 "$APP_ROOT"
install -d -m 700 "$APP_ROOT/data"
install -m 700 "$REPO_DIR/admin/wg_admin.py" "$APP_ROOT/wg_admin.py"

if [[ ! -f "$ENV_DIR/wg-admin.env" ]]; then
  install -d -m 700 "$ENV_DIR"
  install -m 600 "$REPO_DIR/templates/wg-admin.env.example" "$ENV_DIR/wg-admin.env"
  echo "Created $ENV_DIR/wg-admin.env. Edit WG_ENDPOINT before starting the service."
fi

install -m 644 "$REPO_DIR/admin/wg-admin.service" /etc/systemd/system/wg-admin.service
systemctl daemon-reload

if [[ ! -f "$APP_ROOT/auth.json" ]]; then
  echo "No auth.json found. Run: python3 $REPO_DIR/scripts/init-admin-auth.py --root $APP_ROOT"
fi

echo "Installed wg-admin. Start it with: systemctl enable --now wg-admin"
