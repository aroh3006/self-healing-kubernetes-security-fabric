"""Runs every scenario against a running backend and prints the result.

    .venv\\Scripts\\python.exe scripts\\demo.py [scenario-id ...]
"""
import sys

import httpx

BASE = "http://127.0.0.1:8000/api/v1"


def main(ids):
    with httpx.Client(timeout=60) as c:
        ids = ids or [s["id"] for s in c.get(f"{BASE}/simulations/scenarios").json()]
        failed = 0
        for sid in ids:
            r = c.post(f"{BASE}/simulations/run", json={"scenario_id": sid}).json()
            print(("PASS" if r["passed"] else "FAIL"), sid, f"{r['duration_ms']} ms")
            for chk in r["checks"]:
                if not chk["ok"]:
                    failed += 1
                    print("   x", chk["name"], "expected", chk["expected"], "actual", chk["actual"])
        sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main(sys.argv[1:])
