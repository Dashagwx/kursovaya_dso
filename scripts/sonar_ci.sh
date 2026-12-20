#!/usr/bin/env bash
# SAST with an ephemeral SonarQube Community Edition (service container).
# 1. wait for the server, 2. set admin password, project and quality gate,
# 3. run the scanner, 4. wait for the analysis, 5. export results to reports/.
set -euo pipefail

SONAR_URL="${SONAR_URL:-http://localhost:9000}"
PROJECT="secure-shop-api"
ADMIN_PASS="Ci-Admin-Passw0rd!2024"
OUT="reports"
mkdir -p "$OUT"

echo "== waiting for SonarQube"
for _ in $(seq 1 90); do
  status=$(curl -s "$SONAR_URL/api/system/status" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("status",""))' 2>/dev/null || true)
  [ "$status" = "UP" ] && break
  sleep 5
done
[ "$status" = "UP" ] || { echo "SonarQube did not start"; exit 1; }

echo "== initial configuration"
# Factory default of a fresh SonarQube container, changed immediately below.
DEFAULT_AUTH="admin:admin"  # gitleaks:allow
curl -sf -u "$DEFAULT_AUTH" -X POST "$SONAR_URL/api/users/change_password" \
  --data-urlencode "login=admin" --data-urlencode "previousPassword=admin" \
  --data-urlencode "password=$ADMIN_PASS" >/dev/null
AUTH="admin:$ADMIN_PASS"
api() { curl -sf -u "$AUTH" -X POST "$SONAR_URL/api/$1" "${@:2}"; }

api projects/create --data-urlencode "project=$PROJECT" --data-urlencode "name=Secure Shop API" >/dev/null

# Every CI run is a first analysis, so "new code" conditions of the default
# gate would never trigger. The course gate checks the OVERALL code.
api qualitygates/create --data-urlencode "name=GOST-56939-gate" >/dev/null
for cond in "security_rating GT 1" "reliability_rating GT 3" \
            "security_hotspots_reviewed LT 100" "coverage LT 50"; do
  set -- $cond
  api qualitygates/create_condition --data-urlencode "gateName=GOST-56939-gate" \
    --data-urlencode "metric=$1" --data-urlencode "op=$2" --data-urlencode "error=$3" >/dev/null
done
api qualitygates/select --data-urlencode "gateName=GOST-56939-gate" \
  --data-urlencode "projectKey=$PROJECT" >/dev/null

TOKEN=$(api user_tokens/generate --data-urlencode "name=ci" \
  --data-urlencode "type=GLOBAL_ANALYSIS_TOKEN" | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')

run_analysis() {
  echo "== running sonar-scanner"
  docker run --rm --network host --user "$(id -u):$(id -g)" \
    -e SONAR_HOST_URL="$SONAR_URL" -e SONAR_TOKEN="$TOKEN" \
    -e SONAR_USER_HOME=/usr/src/.sonar \
    -v "$PWD:/usr/src" sonarsource/sonar-scanner-cli:5.0.1

  echo "== waiting for background analysis"
  TASK_ID=$(grep '^ceTaskId=' .scannerwork/report-task.txt | cut -d= -f2)
  for _ in $(seq 1 60); do
    ce=$(curl -s -u "$AUTH" "$SONAR_URL/api/ce/task?id=$TASK_ID" | python3 -c 'import sys,json;print(json.load(sys.stdin)["task"]["status"])')
    [ "$ce" = "SUCCESS" ] && return 0
    [ "$ce" = "FAILED" ] && { echo "analysis failed"; exit 1; }
    sleep 3
  done
}

run_analysis

# GOST 5.10: every security hotspot must be analysed. Reviews made by the
# team are stored in the repository (security/sonar-hotspot-reviews.json)
# because the CI SonarQube instance is ephemeral. They are applied here and
# the analysis is repeated so that the quality gate reflects them.
echo "== applying recorded hotspot reviews"
curl -sf -u "$AUTH" "$SONAR_URL/api/hotspots/search?projectKey=$PROJECT&ps=500" > /tmp/hotspots.json
APPLIED=$(python3 - "$SONAR_URL" "$AUTH" <<'PYEOF'
import base64, json, sys, urllib.parse, urllib.request
url, auth = sys.argv[1], sys.argv[2]
try:
    reviews = json.load(open("security/sonar-hotspot-reviews.json", encoding="utf-8"))
except OSError:
    reviews = []
hotspots = json.load(open("/tmp/hotspots.json"))["hotspots"]
token = base64.b64encode(auth.encode()).decode()
applied = 0
for h in hotspots:
    path = h["component"].split(":", 1)[-1]
    for r in reviews:
        if r["rule"] == h.get("ruleKey") and r["file"] == path:
            data = urllib.parse.urlencode({"hotspot": h["key"], "status": "REVIEWED",
                                           "resolution": r["resolution"],
                                           "comment": r["justification"]}).encode()
            req = urllib.request.Request(f"{url}/api/hotspots/change_status", data=data,
                                         headers={"Authorization": f"Basic {token}"})
            urllib.request.urlopen(req)
            applied += 1
            print(f"reviewed {h['ruleKey']} {path}:{h.get('line')} -> {r['resolution']}", file=sys.stderr)
print(applied)
PYEOF
)
echo "applied reviews: $APPLIED"
if [ "$APPLIED" -gt 0 ]; then
  run_analysis
fi

echo "== exporting results"
get() { curl -sf -u "$AUTH" "$SONAR_URL/api/$1"; }
get "qualitygates/project_status?projectKey=$PROJECT" > "$OUT/sonar-qualitygate.json"
get "issues/search?componentKeys=$PROJECT&types=VULNERABILITY,BUG&ps=500" > "$OUT/sonar-issues.json"
get "hotspots/search?projectKey=$PROJECT&ps=500" > "$OUT/sonar-hotspots.json"
get "measures/component?component=$PROJECT&metricKeys=ncloc,bugs,vulnerabilities,security_hotspots,code_smells,coverage,duplicated_lines_density,security_rating,reliability_rating,sqale_rating" > "$OUT/sonar-measures.json"

python3 - <<'EOF'
import json
qg = json.load(open("reports/sonar-qualitygate.json"))["projectStatus"]
print("Quality Gate:", qg["status"])
for c in qg.get("conditions", []):
    print(f"  {c['metricKey']:30} {c['status']:6} actual={c.get('actualValue')} threshold={c.get('errorThreshold')}")
hs = json.load(open("reports/sonar-hotspots.json"))["hotspots"]
print("Security hotspots:", len(hs))
for h in hs:
    print(f"  [{h['vulnerabilityProbability']}] {h['component'].split(':')[-1]}:{h.get('line')} {h['message']}")
EOF
