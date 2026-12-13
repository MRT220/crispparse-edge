import base64, hashlib, hmac, os, re, secrets, time
from typing import Any
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

KID = "gml-root-2026-v1"
KEY_DIR = os.environ.get("GML_KEY_DIR") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "keys")

def _load_ed25519() -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.from_private_bytes(
        open(os.path.join(KEY_DIR, "ed25519.seed"), "rb").read()
    )

def sign_http_request(
    method: str, target_uri: str, body: bytes, agent_id: str, created: int | None = None
) -> dict[str, str]:
    ed_priv = _load_ed25519()
    ts = int(time.time()) if created is None else int(created)
    nonce = secrets.token_hex(12)
    digest_b64 = base64.b64encode(hashlib.sha256(body).digest()).decode("ascii")
    content_digest = f"sha-256=:{digest_b64}:"
    sig_params = (
        f'("@method" "@target-uri" "content-digest" "x-gml-agent-id")'
        f';created={ts};keyid="{KID}";alg="ed25519";nonce="{nonce}"'
    )
    sig_base = "\n".join([
        f'"@method": {method.upper()}',
        f'"@target-uri": {target_uri}',
        f'"content-digest": {content_digest}',
        f'"x-gml-agent-id": {agent_id}',
        f'"@signature-params": {sig_params}',
    ]).encode("utf-8")
    sig_b64 = base64.b64encode(ed_priv.sign(sig_base)).decode("ascii")
    return {
        "Content-Digest": content_digest,
        "X-GML-Agent-Id": agent_id,
        "Signature-Input": f"sig1={sig_params}",
        "Signature": f"sig1=:{sig_b64}:",
    }

def verify_http_request(
    method: str, target_uri: str, body: bytes, headers: dict[str, str], max_skew: int = 300
) -> dict[str, Any]:
    t0 = time.perf_counter()
    h = {k.lower(): v for k, v in headers.items()}
    expected_digest = f"sha-256=:{base64.b64encode(hashlib.sha256(body).digest()).decode('ascii')}:"
    if not hmac.compare_digest(h.get("content-digest", ""), expected_digest):
        raise ValueError("CONTENT_DIGEST_MISMATCH")

    sig_input = h.get("signature-input", "")
    if not sig_input.startswith("sig1="):
        raise ValueError("INVALID_SIGNATURE_INPUT")
    sig_params = sig_input[5:]

    m_ts = re.search(r";created=(\d+)", sig_params)
    m_kid = re.search(r';keyid="([^"]+)"', sig_params)
    m_alg = re.search(r';alg="([^"]+)"', sig_params)
    if not (m_ts and m_kid and m_alg):
        raise ValueError("MISSING_SIGNATURE_PARAMS")
    if m_kid.group(1) != KID or m_alg.group(1) != "ed25519":
        raise ValueError("UNSUPPORTED_KEY_OR_ALG")
    if abs(int(time.time()) - int(m_ts.group(1))) > max_skew:
        raise ValueError("REQUEST_TIMESTAMP_OUT_OF_WINDOW")

    m_sig = re.match(r"^sig1=:([A-Za-z0-9+/=]+):$", h.get("signature", ""))
    if not m_sig:
        raise ValueError("INVALID_SIGNATURE_HEADER")

    agent_id = h.get("x-gml-agent-id", "")
    sig_base = "\n".join([
        f'"@method": {method.upper()}',
        f'"@target-uri": {target_uri}',
        f'"content-digest": {h["content-digest"]}',
        f'"x-gml-agent-id": {agent_id}',
        f'"@signature-params": {sig_params}',
    ]).encode("utf-8")

    ed_pub = _load_ed25519().public_key()
    try:
        ed_pub.verify(base64.b64decode(m_sig.group(1)), sig_base)
    except InvalidSignature as exc:
        raise ValueError("RFC9421_SIGNATURE_INVALID") from exc

    return {
        "rfc9421_valid": True,
        "kid": KID,
        "alg": "ed25519",
        "agent_id": agent_id,
        "header_bytes": sum(len(k) + len(v) for k, v in headers.items()),
        "verify_ms": round((time.perf_counter() - t0) * 1000, 3),
    }
