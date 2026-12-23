#!/usr/bin/env bash
set -euo pipefail

if [ $# -lt 1 ]; then
  echo "Usage: ./push_to_hetzner.sh root@<HETZNER_IP>"
  exit 1
fi

TARGET="$1"

ssh "$TARGET" "mkdir -p /opt/crispparse-edge /opt/gml-pqc-attest/keys && chmod 700 /opt/gml-pqc-attest/keys"

rsync -az --delete --exclude '.venv' --exclude '__pycache__' --exclude 'audit_reports' \
  ~/crispparse-edge/ "$TARGET:/opt/crispparse-edge/"

rsync -az --exclude '.venv' --exclude '__pycache__' \
  ~/gml-pqc-attest/ "$TARGET:/opt/gml-pqc-attest/"

ssh "$TARGET" 'bash -s' << 'REMOTE'
set -euo pipefail
sed -i 's|os.path.expanduser("~/gml-pqc-attest")|"/opt/gml-pqc-attest"|g' /opt/crispparse-edge/app.py
sed -i 's|os.path.expanduser("~/gml-pqc-attest")|"/opt/gml-pqc-attest"|g' /opt/gml-pqc-attest/gml_pqc_sdk.py /opt/gml-pqc-attest/gml_rfc9421.py 2>/dev/null || true

chown -R www-data:www-data /opt/crispparse-edge /opt/gml-pqc-attest
chmod 700 /opt/gml-pqc-attest/keys
chmod 600 /opt/gml-pqc-attest/keys/*

if [ ! -d /opt/crispparse-edge/.venv ]; then
  python3 -m venv /opt/crispparse-edge/.venv
fi
/opt/crispparse-edge/.venv/bin/pip install -q --upgrade pip "cryptography>=48" fastapi uvicorn httpx "markitdown[pdf,docx,xlsx]" beautifulsoup4

cp /opt/crispparse-edge/deploy-hetzner/crispparse-edge.service /etc/systemd/system/crispparse-edge.service
systemctl daemon-reload
systemctl enable --now crispparse-edge
systemctl restart crispparse-edge
sleep 2
curl -fsS http://127.0.0.1:8091/.well-known/gml-pqc-keys.json | head -c 160
echo ""
echo "HETZNER_EDGE_LIVE_OK"
REMOTE
