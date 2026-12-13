#!/usr/bin/env python3
"""Verify signed GML-AUDIT-V1 scorecards and compile an executive audit report."""
import glob, json, os
from gml_verify_standalone import DEFAULT_ROOT_KEYS, verify_artifact

files = sorted(glob.glob("audit_reports/*_scorecard.json"))
rows = []

for path in files:
    raw = json.load(open(path, "r", encoding="utf-8"))
    env_doc = raw.get("signed_scorecard", raw)
    ver = verify_artifact(env_doc, DEFAULT_ROOT_KEYS)
    assert ver["offline_valid"] is True
    p = env_doc["envelope"]["payload"]
    sig = p.get("signals", {})
    missing = [k for k, ok in sig.items() if not ok]
    rows.append({
        "origin": p["target_origin"],
        "grade": p["grade"],
        "score": p["readiness_score"],
        "missing": ", ".join(missing) if missing else "None",
        "sha256": env_doc["envelope"]["payload_sha256"][:16] + "...",
    })

lines = [
    "# GoldMarkLabs x CrispParse — Verified AI & PQC Readiness Audit Brief",
    "",
    f"Issuer: `{DEFAULT_ROOT_KEYS['issuer']}` | Root Key ID: `{DEFAULT_ROOT_KEYS['kid']}` | Signatures: `Ed25519 + NIST ML-DSA-65`",
    "",
    "| Target Origin | Grade | Score | Missing Discovery / Clearing Signals | Signed Digest |",
    "| :--- | :---: | :---: | :--- | :--- |",
]
for r in rows:
    lines.append(f"| {r['origin']} | **{r['grade']}** | {r['score']}/100 | `{r['missing']}` | `{r['sha256']}` |")

out_path = "audit_reports/EXECUTIVE_AUDIT_BRIEF.md"
open(out_path, "w", encoding="utf-8").write("\n".join(lines) + "\n")
print(f"VERIFIED_AND_COMPILED {len(rows)} SCORECARDS -> {out_path}")
print("\n".join(lines[4:]))
