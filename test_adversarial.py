import base64, copy, json, os, sys, urllib.error, urllib.request

sys.path.insert(0, os.path.expanduser("~/gml-pqc-attest"))
from gml_pqc_sdk import verify_offline
from gml_rfc9421 import sign_http_request

BASE = "http://127.0.0.1:8091"

def req(path, body=None, extra_headers=None):
    headers = {"Content-Type": "application/json"}
    if extra_headers:
        headers.update(extra_headers)
    data = json.dumps(body).encode("utf-8") if body is not None else None
    r = urllib.request.Request(BASE + path, data=data, headers=headers)
    with urllib.request.urlopen(r) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))

_, keys_doc = req("/.well-known/gml-pqc-keys.json")

# 1. HTTP 402 Payment Challenge -> Paid Settlement Receipt
unpaid_payload = {
    "content_b64": base64.b64encode(b"<p>Metered enterprise feed.</p>").decode(),
    "filename": "feed.html",
    "require_x402": True,
}
try:
    req("/v1/ingest", unpaid_payload)
    raise AssertionError("Expected 402 Payment Required")
except urllib.error.HTTPError as e:
    assert e.code == 402
    print("1. X402 CHALLENGE:", e.code, e.headers.get("X-Payment-Required"))

status, paid_res = req("/v1/ingest", unpaid_payload, extra_headers={"X-Payment": "x402-base-usdc-tx-0xabc123"})
assert status == 200 and paid_res["x402_settled"] is True
assert verify_offline(paid_res["c2pa_receipt"], keys_doc)["offline_valid"] is True
print("2. X402 SETTLED + C2PA 2.5 SIGNED:", {"x402_settled": paid_res["x402_settled"], "kid": paid_res["c2pa_receipt"]["envelope"]["kid"]})

# 2. Tamper Rejection Test (1-character mutation in payload)
tampered = copy.deepcopy(paid_res["c2pa_receipt"])
tampered["envelope"]["payload"]["x402_settled"] = False
try:
    req("/v1/verify", {"receipt": tampered})
    raise AssertionError("Expected tamper rejection")
except urllib.error.HTTPError as e:
    assert e.code == 400
    print("3. TAMPER REJECTED:", e.code, json.loads(e.read())["detail"][:48])

# 3. Sub-Second KYA Passport Revocation + Signed Status List
rogue_agent = "kya-rogue-test-99"
_, rev_res = req("/v1/kya/revoke", {"agent_id": rogue_agent, "reason": "ANOMALOUS_SCRAPE_RATE"})
_, status_doc = req("/.well-known/gml-status-list.json")
assert verify_offline(status_doc, keys_doc)["offline_valid"] is True
assert rogue_agent in status_doc["envelope"]["payload"]["revoked_agents"]

signed_body = json.dumps({
    "content_b64": base64.b64encode(b"<p>Hello</p>").decode(),
    "require_rfc9421": True,
}).encode("utf-8")
sig_hdrs = sign_http_request("POST", BASE + "/v1/ingest", signed_body, agent_id=rogue_agent)
r = urllib.request.Request(BASE + "/v1/ingest", data=signed_body, headers={"Content-Type": "application/json", **sig_hdrs})
try:
    urllib.request.urlopen(r)
    raise AssertionError("Expected 403 revoked rejection")
except urllib.error.HTTPError as e:
    assert e.code == 403
    print("4. REVOCATION ENFORCED + STATUS LIST SIGNED:", e.code, json.loads(e.read()))
