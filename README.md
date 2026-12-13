# CrispParse x GoldMarkLabs Edge (`gml-root-2026-v1`)

Post-quantum verified web and document ingestion edge producing C2PA 2.5 manifests dual-signed with **Ed25519 + NIST FIPS 204 ML-DSA-65**.

## Discovery & Trust Endpoints
- `GET /.well-known/gml-pqc-keys.json` — Hybrid Ed25519 + ML-DSA-65 root public keys
- `GET /.well-known/gml-status-list.json` — Dual-signed KYA Passport revocation registry
- `GET /.well-known/x402.json` & `GET /.well-known/paycheck.json` — HTTP 402 Base L2 USDC clearing metadata
- `GET /.well-known/mcp.json` & `POST /mcp` — Model Context Protocol JSON-RPC 2.0 server
- `GET /.well-known/agent.json` — Google A2A AgentCard manifest
- `GET /llms.txt` — LLM-readable capability and endpoint index

## Core APIs & CLI
- `POST /v1/ingest` — Sanitized Markdown conversion (`HTML`, `PDF`, `DOCX`, `XLSX`, `CSV`, `TXT`) with hidden-Unicode, prompt-injection, and secret redaction plus 64-bit SimHash fingerprinting
- `POST /v1/audit` — Public origin AI/PQC exposure scan returning a signed `GML-AUDIT-V1` scorecard
- `POST /v1/pqc/verify` & `POST /v1/verify` — Offline verification of any `GML-HYBRID-PQC-V1` envelope
- `GET /v1/ledger` & `GET /v1/ledger/verify` — Tamper-evident SHA-256 Merkle flight recorder
- `GET /v1/health/crypto` — Ephemeral Ed25519 + ML-DSA-65 roundtrip and ledger health probe

## Quickstart Commands
```bash
python3 cp_cli.py audit example.com
python3 cp_cli.py --agent-id kya-agent-prod-01 ingest example.com
python3 gml_verify_standalone.py crispparse-c2pa-receipt.json
```
