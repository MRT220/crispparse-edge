import copy, os, py_compile, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

prod_keys = os.path.expanduser("~/gml-pqc-attest/keys")
has_prod = os.path.isfile(os.path.join(prod_keys, "ed25519.seed"))
if has_prod:
    os.environ.setdefault("GML_KEY_DIR", prod_keys)
else:
    tmp_dir = tempfile.mkdtemp(prefix="gml_ci_keys_")
    open(os.path.join(tmp_dir, "ed25519.seed"), "wb").write(os.urandom(32))
    open(os.path.join(tmp_dir, "mldsa65.seed"), "wb").write(os.urandom(32))
    os.environ["GML_KEY_DIR"] = tmp_dir

for fn in ["app.py", "crispparse_sdk.py", "cp_cli.py", "gml_verify_standalone.py", "gml_pqc_sdk.py", "gml_rfc9421.py"]:
    py_compile.compile(os.path.join(ROOT, fn), doraise=True)

from gml_pqc_sdk import attest_c2pa_manifest, export_discovery_doc, verify_offline
from gml_rfc9421 import sign_http_request, verify_http_request
from gml_verify_standalone import DEFAULT_ROOT_KEYS, verify_artifact

keys = export_discovery_doc()
assert keys["kid"] == DEFAULT_ROOT_KEYS["kid"]

signed = attest_c2pa_manifest({"c2pa_version": "2.5", "source": "ci-check", "content_sha256": "abc123"})
assert verify_offline(signed, keys)["offline_valid"] is True
assert verify_artifact(signed, keys)["offline_valid"] is True
if has_prod:
    assert verify_artifact(signed, DEFAULT_ROOT_KEYS)["offline_valid"] is True

tampered = copy.deepcopy(signed)
tampered["envelope"]["payload"]["content_sha256"] = "tampered"
try:
    verify_artifact(tampered, keys)
    raise AssertionError("Expected tamper rejection")
except ValueError:
    pass

hdrs = sign_http_request("POST", "https://crispparse.com/v1/ingest", b"{}", "kya-ci-01")
assert verify_http_request("POST", "https://crispparse.com/v1/ingest", b"{}", hdrs)["rfc9421_valid"] is True

print("CI_OFFLINE_SUITE_PASSED_OK")
