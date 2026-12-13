# CrispParse × GoldMarkLabs Edge (`gml-root-2026-v1`)

Post-quantum verified web & document ingestion edge producing C2PA 2.5 manifests dual-signed with **Ed25519** + **NIST FIPS 204 ML-DSA-65**.

## Discovery & Trust Endpoints
- `GET /.well-known/gml-pqc-keys.json` — Hybrid Ed25519 + ML-DSA-65 root public keys
- `GET /.well-known/gml-status-list.json` — Dual-signed KYA Passport revocation registry
- `GET /.well-known/x402.json` — HTTP 402 Base L2 USDC clearing metadata (`0.0025 USDC`)
- `GET /.well-known/mcp.json` & `POST /mcp` — Model Context Protocol JSON-RPC 2.0 server
- `GET /.well-known/agent.json` — Google A2A AgentCard manifest
- `GET /llms.txt` — LLM-readable capability & endpoint index

## Core APIs & CLI
- `POST /v1/ingest` — Sanitized Markdown conversion (`HTML`, `PDF`, `DOCX`, `XLSX`, `CSV`, `TXT`) with prompt-injection & secret redaction
- `POST /v1/audit` — Public origin AI/PQC exposure scan returning a signed `GML-AUDIT-V1` scorecard
- `POST /v1/verify` — Zero-trust verification of any `GML-HYBRID-PQC-V1` envelope
- `GET /v1/ledger` & `GET /v1/ledger/verify` — Tamper-evident SHA-256 Merkle flight recorder
- `GET /v1/health/crypto` — Live ephemeral `Ed25519` + `ML-DSA-65` roundtrip & ledger health probe

### Quickstart Commands
```bash
python3 cp_cli.py audit [https://example.com](https://example.com)
python3 cp_cli.py --agent-id kya-agent-prod-01 ingest [https://example.com](https://example.com) --sign
python3 gml_verify_standalone.py ~/Desktop/crispparse-c2pa-receipt.json
cd ~/crispparse-edge && .venv/bin/python gml_verify_standalone.py /home/tahir/Desktop/crispparse-c2pa-receipt.json
.venv/bin/python gml_verify_standalone.py /home/tahir/Desktop/gml-audit-scorecard.json

cat << 'EOF' > README.md
# CrispParse x GoldMarkLabs Edge (gml-root-2026-v1)

Post-quantum verified web and document ingestion edge producing C2PA 2.5 manifests dual-signed with Ed25519 + NIST FIPS 204 ML-DSA-65.

## Discovery & Trust Endpoints
- GET /.well-known/gml-pqc-keys.json — Hybrid Ed25519 + ML-DSA-65 root public keys
- GET /.well-known/gml-status-list.json — Dual-signed KYA Passport revocation registry
- GET /.well-known/x402.json — HTTP 402 Base L2 USDC clearing metadata (0.0025 USDC)
- GET /.well-known/mcp.json & POST /mcp — Model Context Protocol JSON-RPC 2.0 server
- GET /.well-known/agent.json — Google A2A AgentCard manifest
- GET /llms.txt — LLM-readable capability and endpoint index

## Core APIs & CLI
- POST /v1/ingest — Sanitized Markdown conversion (HTML, PDF, DOCX, XLSX, CSV, TXT) with prompt-injection and secret redaction
- POST /v1/audit — Public origin AI/PQC exposure scan returning a signed GML-AUDIT-V1 scorecard
- POST /v1/verify — Zero-trust verification of any GML-HYBRID-PQC-V1 envelope
- GET /v1/ledger & GET /v1/ledger/verify — Tamper-evident SHA-256 Merkle flight recorder
- GET /v1/health/crypto — Live ephemeral Ed25519 + ML-DSA-65 roundtrip and ledger health probe

## Quickstart Commands

    python3 cp_cli.py audit https://example.com
    python3 cp_cli.py --agent-id kya-agent-prod-01 ingest https://example.com --sign
    python3 gml_verify_standalone.py ~/Desktop/crispparse-c2pa-receipt.json
