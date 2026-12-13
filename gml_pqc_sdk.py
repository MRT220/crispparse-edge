import base64, hashlib, hmac, json, os, secrets, time
from typing import Any
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

KID = "gml-root-2026-v1"
CTX = b"goldmarklabs-c2pa-v2.5"
KEY_DIR = os.environ.get("GML_KEY_DIR") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "keys")

def _canon(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")

def _thumbprint(raw: bytes) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")

def export_discovery_doc() -> dict[str, Any]:
    ed_pub = ed25519.Ed25519PrivateKey.from_private_bytes(
        open(os.path.join(KEY_DIR, "ed25519.seed"), "rb").read()
    ).public_key()
    pq_pub = mldsa.MLDSA65PrivateKey.from_seed_bytes(
        open(os.path.join(KEY_DIR, "mldsa65.seed"), "rb").read()
    ).public_key()
    ed_raw = ed_pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    pq_raw = pq_pub.public_bytes_raw()
    return {
        "issuer": "goldmarklabs.com",
        "schema_id": "GML-HYBRID-PQC-V1",
        "kid": KID,
        "context": CTX.decode(),
        "keys": [
            {"alg": "Ed25519", "use": "sig-fast", "bytes": len(ed_raw), "thumbprint": _thumbprint(ed_raw), "pub_b64": base64.b64encode(ed_raw).decode()},
            {"alg": "ML-DSA-65", "fips": "FIPS-204", "use": "sig-pqc", "bytes": len(pq_raw), "thumbprint": _thumbprint(pq_raw), "pub_b64": base64.b64encode(pq_raw).decode()},
        ],
    }

def attest_c2pa_manifest(claims: dict[str, Any]) -> dict[str, Any]:
    ed_priv = ed25519.Ed25519PrivateKey.from_private_bytes(
        open(os.path.join(KEY_DIR, "ed25519.seed"), "rb").read()
    )
    pq_priv = mldsa.MLDSA65PrivateKey.from_seed_bytes(
        open(os.path.join(KEY_DIR, "mldsa65.seed"), "rb").read()
    )
    envelope = {
        "iss": "goldmarklabs.com",
        "kid": KID,
        "iat": int(time.time()),
        "nonce": secrets.token_hex(16),
        "payload_sha256": hashlib.sha256(_canon(claims)).hexdigest(),
        "payload": claims,
    }
    env_bytes = _canon(envelope)
    return {
        "schema_id": "GML-HYBRID-PQC-V1",
        "context": CTX.decode(),
        "envelope": envelope,
        "signatures": {
            "ed25519": base64.b64encode(ed_priv.sign(env_bytes)).decode(),
            "ml_dsa_65": base64.b64encode(pq_priv.sign(env_bytes, CTX)).decode(),
        },
    }

def verify_offline(receipt: dict[str, Any], discovery_doc: dict[str, Any]) -> dict[str, Any]:
    if receipt.get("schema_id") != discovery_doc.get("schema_id") or receipt.get("context") != discovery_doc.get("context"):
        raise ValueError("CONTEXT_OR_SCHEMA_MISMATCH")
    env = receipt["envelope"]
    if env.get("kid") != discovery_doc.get("kid"):
        raise ValueError("KID_MISMATCH")
    digest = hashlib.sha256(_canon(env["payload"])).hexdigest()
    if not hmac.compare_digest(digest, env["payload_sha256"]):
        raise ValueError("PAYLOAD_DIGEST_MISMATCH")
    key_map = {k["alg"]: base64.b64decode(k["pub_b64"]) for k in discovery_doc["keys"]}
    ed_pub = ed25519.Ed25519PublicKey.from_public_bytes(key_map["Ed25519"])
    pq_pub = mldsa.MLDSA65PublicKey.from_public_bytes(key_map["ML-DSA-65"])
    env_bytes = _canon(env)
    ctx_bytes = discovery_doc["context"].encode("utf-8")
    try:
        ed_pub.verify(base64.b64decode(receipt["signatures"]["ed25519"]), env_bytes)
        pq_pub.verify(base64.b64decode(receipt["signatures"]["ml_dsa_65"]), env_bytes, ctx_bytes)
    except InvalidSignature as exc:
        raise ValueError("HYBRID_SIGNATURE_INVALID") from exc
    return {"offline_valid": True, "issuer": discovery_doc["issuer"], "kid": discovery_doc["kid"], "algs": ["Ed25519", "ML-DSA-65"]}
