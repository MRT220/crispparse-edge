#!/usr/bin/env python3
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from crispparse_sdk import CrispParseClient, CrispParseError


def main() -> int:
    parser = argparse.ArgumentParser(prog="cp_cli", description="CrispParse x GoldMarkLabs Edge CLI")
    parser.add_argument("--base-url", default="http://127.0.0.1:8091")
    parser.add_argument("--agent-id", default=None)
    parser.add_argument("--x402-token", default=None)

    sub = parser.add_subparsers(dest="cmd", required=True)

    p_audit = sub.add_parser("audit", help="Scan a public domain and sign a GML-AUDIT-V1 scorecard")
    p_audit.add_argument("url")

    p_ing = sub.add_parser("ingest", help="Ingest a public URL or local file with C2PA 2.5 + ML-DSA-65 attestation")
    p_ing.add_argument("target")
    p_ing.add_argument("--sign", action="store_true", help="Require RFC 9421 signature verification")

    p_ver = sub.add_parser("verify", help="Verify a saved C2PA receipt or audit scorecard JSON offline")
    p_ver.add_argument("json_file")

    sub.add_parser("ledger", help="Verify the SHA-256 Merkle flight recorder chain")

    args = parser.parse_args()
    client = CrispParseClient(base_url=args.base_url, agent_id=args.agent_id, x402_token=args.x402_token)

    try:
        if args.cmd == "audit":
            out = client.audit_domain(args.url)
        elif args.cmd == "ingest":
            if os.path.exists(args.target):
                out = client.ingest_file(args.target, require_rfc9421=args.sign)
            else:
                out = client.ingest_url(args.target, require_rfc9421=args.sign)
        elif args.cmd == "verify":
            with open(args.json_file, "r", encoding="utf-8") as f:
                doc = json.load(f)
            out = client.verify_envelope(doc)
        elif args.cmd == "ledger":
            out = client.verify_ledger()
        else:
            return 2
    except CrispParseError as exc:
        print(json.dumps({"error": exc.status, "detail": exc.detail}, indent=2), file=sys.stderr)
        return 1

    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
