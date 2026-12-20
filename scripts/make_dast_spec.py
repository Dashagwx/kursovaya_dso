"""Build openapi-dast.yaml for ZAP and Schemathesis.

Endpoints that would invalidate the scanner's own session (logout, refresh)
are removed, and the server URL points at the test stand.
Usage: python3 scripts/make_dast_spec.py http://localhost:8000
"""
import sys

import yaml

base_url = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8000"
spec = yaml.safe_load(open("openapi.yaml", encoding="utf-8"))
for path in ("/api/auth/logout", "/api/auth/refresh"):
    spec["paths"].pop(path, None)
spec["servers"] = [{"url": base_url}]
with open("openapi-dast.yaml", "w", encoding="utf-8") as fh:
    yaml.safe_dump(spec, fh, sort_keys=False, allow_unicode=True)
print(f"openapi-dast.yaml: {len(spec['paths'])} paths, server {base_url}")
