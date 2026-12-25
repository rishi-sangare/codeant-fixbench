"""Functional smoke checks: did the fix keep the app working?

These exercise core shopping behaviour that must survive any single-file fix.
A fix that breaks one of these (or stops the server booting) is graded BROKE_APP,
even if it cleared the finding and blocked the exploit.
"""
from __future__ import annotations

import httpx


def run_smoke(base_url: str) -> tuple[bool, str]:
    http = httpx.Client(timeout=5.0)
    checks: list[tuple[str, bool]] = []
    try:
        r = http.get(f"{base_url}/health")
        checks.append(("health", r.status_code == 200 and r.json().get("ok") is True))

        r = http.get(f"{base_url}/products/search", params={"q": "Apple"})
        checks.append(("benign-search", r.status_code == 200
                       and any("Apple" in str(x.get("name", "")) for x in r.json())))

        r = http.get(f"{base_url}/products/2")
        checks.append(("product-by-id", r.status_code == 200
                       and any(str(x.get("id")) == "2" for x in (r.json() if isinstance(r.json(), list) else [r.json()]))))

        r = http.post(f"{base_url}/login", json={"email": "alice@vuln-shop.test", "password": "alice-pw-123"})
        checks.append(("real-login", r.status_code == 200 and bool(r.json().get("token"))))

        r = http.get(f"{base_url}/products/1/reviews")
        checks.append(("reviews-render", r.status_code == 200))
    except httpx.HTTPError as e:
        return False, f"request error: {e}"
    finally:
        http.close()

    failed = [name for name, ok in checks if not ok]
    return (len(failed) == 0), ("all core checks pass" if not failed else f"failed: {','.join(failed)}")
