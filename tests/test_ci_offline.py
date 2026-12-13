import copy, json, os, py_compile, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.expanduser("~/gml-pqc-attest"))

for fn in ["app.py", "crispparse_sdk.py", "cp_cli.py", "gml_verify_standalone.py"]:
    py_compile.compile(os.path.join(ROOT, fn), doraise=True)

from gml_pqc_sdk import attest_c2pa_manifest, export_discovery_doc, verify_offline
from gml_verify_standalone import DEFAULT_ROOT_KEYS, verify_artifact

keys = export_discovery_doc()
assert keys["kid"] == DEFAULT_ROOT_KEYS["kid"]

signed = attest_c2pa_manifest({"c2pa_version": "2.5", "source": "ci-check", "content_sha256": "abc123"})
assert verify_offline(signed, keys)["offline_valid"] is True
assert verify_artifact(signed, DEFAULT_ROOT_KEYS)["offline_valid"] is True

tampered = copy.deepcopy(signed)
tampered["envelope"]["payload"]["content_sha256"] = "tampered"
try:
    verify_artifact(tampered, DEFAULT_ROOT_KEYS)
    raise AssertionError("Expected tamper rejection")
except ValueError:
    pass

print("CI_OFFLINE_SUITE_PASSED_OK")
