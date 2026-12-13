import asyncio, json, os, sys
from urllib.parse import urlparse
import httpx

sys.path.insert(0, os.path.expanduser("~/gml-pqc-attest"))
from gml_pqc_sdk import attest_c2pa_manifest

OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "audit_reports")
os.makedirs(OUT_DIR, exist_ok=True)

async def audit_one(client: httpx.AsyncClient, raw_url: str) -> dict:
    p = urlparse(raw_url if "://" in raw_url else f"https://{raw_url}")
    origin = f"{p.scheme}://{p.netloc}"
    checks = {}
    for key, path in [
        ("llms_txt", "/llms.txt"),
        ("x402_manifest", "/.well-known/x402.json"),
        ("pqc_keys", "/.well-known/gml-pqc-keys.json"),
        ("robots_txt", "/robots.txt"),
    ]:
        try:
            r = await client.get(origin + path)
            checks[key] = r.status_code == 200 and len(r.content) > 0
        except Exception:
            checks[key] = False

    score = sum([
        35 if checks["pqc_keys"] else 0,
        30 if checks["x402_manifest"] else 0,
        25 if checks["llms_txt"] else 0,
        10 if checks["robots_txt"] else 0,
    ])
    grade = "A" if score >= 85 else "B" if score >= 60 else "C" if score >= 30 else "D"
    scorecard = attest_c2pa_manifest({
        "type": "GML-AUDIT-V1",
        "target_origin": origin,
        "readiness_score": score,
        "grade": grade,
        "signals": checks,
    })
    fname = os.path.join(OUT_DIR, f"{p.netloc.replace(':', '_')}_scorecard.json")
    with open(fname, "w", encoding="utf-8") as f:
        json.dump(scorecard, f, indent=2)
    return {"origin": origin, "grade": grade, "score": score, "file": fname}

async def main():
    targets = sys.argv[1:] or ["https://example.com"]
    async with httpx.AsyncClient(timeout=8.0, follow_redirects=True) as client:
        results = await asyncio.gather(*(audit_one(client, t) for t in targets))
    for r in sorted(results, key=lambda x: x["score"]):
        print(f"[{r['grade']}] {r['score']:>3}/100 | {r['origin']} -> {r['file']}")

if __name__ == "__main__":
    asyncio.run(main())
