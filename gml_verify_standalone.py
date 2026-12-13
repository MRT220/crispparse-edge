#!/usr/bin/env python3
"""Standalone Offline Verifier for GoldMarkLabs & CrispParse Hybrid PQC Receipts."""
import argparse, base64, hashlib, hmac, json, sys, urllib.request
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

DEFAULT_ROOT_KEYS = {
  "issuer": "goldmarklabs.com",
  "schema_id": "GML-HYBRID-PQC-V1",
  "kid": "gml-root-2026-v1",
  "context": "goldmarklabs-c2pa-v2.5",
  "keys": [
    {
      "alg": "Ed25519",
      "use": "sig-fast",
      "bytes": 32,
      "thumbprint": "r9vn6mz7nLEISL-dBN8-zRA0ByZk4WohierMUJbmyC4",
      "pub_b64": "4xCkBB2CHtFrXJ8Ufl7g0g3bs+sd8vdJm3LgQxgAGb0="
    },
    {
      "alg": "ML-DSA-65",
      "fips": "FIPS-204",
      "use": "sig-pqc",
      "bytes": 1952,
      "thumbprint": "sJvrcFnm077BIhIRJq4l4osP2oaoCZv7vEnEqBrAgVg",
      "pub_b64": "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"
    }
  ]
}

def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")

def load_keys(source: str | None) -> dict:
    if not source:
        return DEFAULT_ROOT_KEYS
    if source.startswith(("http://", "https://")):
        with urllib.request.urlopen(source, timeout=10.0) as r:
            return json.loads(r.read().decode("utf-8"))
    with open(source, "r", encoding="utf-8") as f:
        return json.load(f)

def verify_artifact(doc: dict, root: dict) -> dict:
    if doc.get("schema_id") != root.get("schema_id") or doc.get("context") != root.get("context"):
        raise ValueError("CONTEXT_OR_SCHEMA_MISMATCH")
    env = doc["envelope"]
    if env.get("kid") != root.get("kid"):
        raise ValueError("KID_MISMATCH")
    if not hmac.compare_digest(hashlib.sha256(canon(env["payload"])).hexdigest(), env["payload_sha256"]):
        raise ValueError("PAYLOAD_DIGEST_MISMATCH")

    kmap = {k["alg"]: base64.b64decode(k["pub_b64"]) for k in root["keys"]}
    env_bytes = canon(env)
    ctx_bytes = root["context"].encode("utf-8")
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(kmap["Ed25519"]).verify(
            base64.b64decode(doc["signatures"]["ed25519"]), env_bytes
        )
        mldsa.MLDSA65PublicKey.from_public_bytes(kmap["ML-DSA-65"]).verify(
            base64.b64decode(doc["signatures"]["ml_dsa_65"]), env_bytes, ctx_bytes
        )
    except InvalidSignature as exc:
        raise ValueError("HYBRID_SIGNATURE_INVALID") from exc

    payload = env.get("payload", {})
    return {
        "offline_valid": True,
        "issuer": root["issuer"],
        "kid": root["kid"],
        "algorithms": ["Ed25519", "ML-DSA-65"],
        "artifact_type": payload.get("type", "C2PA-2.5-MANIFEST"),
        "subject": payload.get("source") or payload.get("target_origin") or "checkpoint",
    }

def main() -> int:
    ap = argparse.ArgumentParser(description="Verify GoldMarkLabs / CrispParse PQC receipts offline.")
    ap.add_argument("receipt_json", help="Path to signed receipt or scorecard JSON")
    ap.add_argument("--keys", default=None, help="Optional path or URL to gml-pqc-keys.json")
    args = ap.parse_args()
    try:
        with open(args.receipt_json, "r", encoding="utf-8") as f:
            doc = json.load(f)
        out = verify_artifact(doc, load_keys(args.keys))
    except Exception as exc:
        print(json.dumps({"offline_valid": False, "error": str(exc)}, indent=2), file=sys.stderr)
        return 1
    print(json.dumps(out, indent=2))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
