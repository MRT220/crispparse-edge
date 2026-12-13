# CrispParse x GoldMarkLabs — Integration Guide

## 1. Streamable HTTP MCP Server
Add CrispParse to Claude Desktop, Cursor, or any MCP-compatible agent runtime:

    {
      "mcpServers": {
        "crispparse": {
          "url": "https://crispparse.com/mcp"
        }
      }
    }

Tools exposed at POST /mcp:
- crispparse_verified_ingest — Sanitizes HTML/PDF/DOCX/XLSX/CSV/TXT into Markdown sealed with a C2PA 2.5 + ML-DSA-65 receipt.
- gml_domain_exposure_audit — Scans an origin for llms.txt, agent.json, x402.json, and gml-pqc-keys.json, returning a signed GML-AUDIT-V1 scorecard.

## 2. REST API Quickstart (cURL)

    curl -s -X POST https://crispparse.com/v1/audit -H "Content-Type: application/json" -d '{"url":"https://example.com"}'
    curl -s -X POST https://crispparse.com/v1/ingest -H "Content-Type: application/json" -d '{"url":"https://example.com"}'

## 3. Zero-Dependency Offline Verification

    python3 gml_verify_standalone.py crispparse-c2pa-receipt.json
