import base64
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request
from typing import Any

GML_DIR = os.path.expanduser("~/gml-pqc-attest")
if os.path.isdir(GML_DIR) and GML_DIR not in sys.path:
    sys.path.insert(0, GML_DIR)

try:
    from gml_pqc_sdk import verify_offline as _gml_verify_offline
    from gml_rfc9421 import sign_http_request as _gml_sign_request
except ImportError:
    _gml_verify_offline = None
    _gml_sign_request = None


class CrispParseError(Exception):
    def __init__(self, status: int, detail: Any):
        self.status = status
        self.detail = detail
        super().__init__(f"HTTP {status}: {detail}")


class CrispParseClient:
    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8091",
        agent_id: str | None = None,
        x402_token: str | None = None,
        auto_verify: bool = True,
    ):
        self.base_url = base_url.rstrip("/")
        self.agent_id = agent_id
        self.x402_token = x402_token
        self.auto_verify = auto_verify
        self._cached_keys: dict[str, Any] | None = None

    def _request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        url = self.base_url + path
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        raw_body = json.dumps(body).encode("utf-8") if body is not None else None

        if self.agent_id and _gml_sign_request is not None:
            headers.update(_gml_sign_request(method, url, raw_body or b"", agent_id=self.agent_id))
        if self.x402_token:
            headers["X-Payment"] = self.x402_token

        req = urllib.request.Request(url, data=raw_body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=15.0) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw_err = exc.read().decode("utf-8", errors="replace")
            try:
                detail = json.loads(raw_err)
            except json.JSONDecodeError:
                detail = raw_err
            raise CrispParseError(exc.code, detail) from None

    def get_pqc_keys(self, refresh: bool = False) -> dict[str, Any]:
        if self._cached_keys is None or refresh:
            self._cached_keys = self._request("GET", "/.well-known/gml-pqc-keys.json")
        return self._cached_keys

    def verify_envelope(self, envelope_doc: dict[str, Any]) -> dict[str, Any]:
        keys = self.get_pqc_keys()
        if _gml_verify_offline is not None:
            return _gml_verify_offline(envelope_doc, keys)
        env = envelope_doc.get("envelope", {})
        canonical = json.dumps(env.get("payload", {}), sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest_ok = hashlib.sha256(canonical).hexdigest() == env.get("payload_sha256")
        return {"digest_valid": digest_ok, "kid": env.get("kid"), "mode": "stdlib-digest-only"}

    def ingest_url(self, url: str, require_rfc9421: bool = False, require_x402: bool = False) -> dict[str, Any]:
        res = self._request(
            "POST",
            "/v1/ingest",
            {"url": url, "require_rfc9421": require_rfc9421, "require_x402": require_x402},
        )
        if self.auto_verify:
            res["sdk_verification"] = self.verify_envelope(res["c2pa_receipt"])
        return res

    def ingest_file(self, filepath: str, require_rfc9421: bool = False, require_x402: bool = False) -> dict[str, Any]:
        with open(filepath, "rb") as f:
            b64 = base64.b64encode(f.read()).decode("ascii")
        res = self._request(
            "POST",
            "/v1/ingest",
            {
                "content_b64": b64,
                "filename": os.path.basename(filepath),
                "require_rfc9421": require_rfc9421,
                "require_x402": require_x402,
            },
        )
        if self.auto_verify:
            res["sdk_verification"] = self.verify_envelope(res["c2pa_receipt"])
        return res

    def audit_domain(self, url: str) -> dict[str, Any]:
        res = self._request("POST", "/v1/audit", {"url": url})
        if self.auto_verify:
            res["sdk_verification"] = self.verify_envelope(res["signed_scorecard"])
        return res

    def verify_ledger(self) -> dict[str, Any]:
        res = self._request("GET", "/v1/ledger/verify")
        if self.auto_verify and "signed_checkpoint" in res:
            res["sdk_verification"] = self.verify_envelope(res["signed_checkpoint"])
        return res
