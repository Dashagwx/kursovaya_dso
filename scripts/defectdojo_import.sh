#!/usr/bin/env bash
# Import pipeline reports into DefectDojo (GOST R 56939-2024: 5.5 defect
# management, 5.23 response to vulnerability information).
#
#   first run (vulnerable):  bash scripts/defectdojo_import.sh import   reports-before 2026-12-20
#   later runs (fixed):      bash scripts/defectdojo_import.sh reimport reports-after  2026-12-20
#
# "reimport" with close_old_findings=true marks findings that disappeared from
# a report as Mitigated - this is what DefectDojo uses for MTTR and SLA.
#
# Needs: curl. Environment: DD_URL (default http://localhost:8080), DD_TOKEN.
set -euo pipefail

MODE="${1:?import|reimport}"
DIR="${2:?reports directory}"
SCAN_DATE="${3:-$(date +%F)}"
DD_URL="${DD_URL:-http://localhost:8080}"
DD_TOKEN="${DD_TOKEN:?set DD_TOKEN (DefectDojo: user menu -> API v2 Key)}"

PRODUCT="Secure Shop API"
PRODUCT_TYPE="Web applications (KII)"
ENGAGEMENT="CI/CD pipeline"

# report file | DefectDojo parser | test title
REPORTS=(
  "gitleaks.json|Gitleaks Scan|Secrets - Gitleaks"
  "sonarqube.sarif|SARIF|SAST - SonarQube"
  "dependency-check-report.sarif|SARIF|SCA - Dependency-Check"
  "trivy-image.json|Trivy Scan|Container - Trivy"
  "results_json.json|Checkov Scan|IaC - Checkov"
  "zap-report.xml|ZAP Scan|DAST - OWASP ZAP"
)

endpoint="import-scan"
[ "$MODE" = "reimport" ] && endpoint="reimport-scan"

for entry in "${REPORTS[@]}"; do
  IFS="|" read -r file scan_type title <<< "$entry"
  path="$DIR/$file"
  if [ ! -f "$path" ]; then
    echo "skip  $title: $path not found"
    continue
  fi
  printf '%-8s %-26s ... ' "$MODE" "$title"
  code=$(curl -s -o /tmp/dd-response.json -w '%{http_code}' \
    -H "Authorization: Token $DD_TOKEN" \
    -F "file=@$path" \
    --form-string "scan_type=$scan_type" \
    --form-string "test_title=$title" \
    --form-string "product_type_name=$PRODUCT_TYPE" \
    --form-string "product_name=$PRODUCT" \
    --form-string "engagement_name=$ENGAGEMENT" \
    --form-string "auto_create_context=true" \
    --form-string "scan_date=$SCAN_DATE" \
    --form-string "minimum_severity=High" \
    --form-string "active=true" \
    --form-string "verified=false" \
    --form-string "close_old_findings=true" \
    --form-string "deduplication_on_engagement=true" \
    "$DD_URL/api/v2/$endpoint/")
  if [ "$code" = "201" ] || [ "$code" = "200" ]; then
    python3 - <<'EOF' 2>/dev/null || echo "HTTP $code"
import json
r = json.load(open("/tmp/dd-response.json"))
stats = r.get("statistics", {})
after = stats.get("after", {}).get("total", {}).get("active", "?")
print(f"HTTP 201, test {r.get('test_id') or r.get('test')}, active findings: {after}")
EOF
  else
    echo "HTTP $code"; head -c 400 /tmp/dd-response.json; echo
  fi
done
echo "Open $DD_URL -> Products -> $PRODUCT"
