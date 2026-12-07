#!/usr/bin/env bash
# Tests de security/scan.sh avec de faux trivy, semgrep et curl (security/tests/fakes).
# Usage : bash security/tests/scan-test.sh
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
SCAN="$HERE/../scan.sh"
fails=0
ok() { echo "ok   $1"; }
ko() { echo "FAIL $1"; fails=$((fails+1)); }

# run <fixtures> [VAR=valeur...] : lance le script dans un dossier neuf ; RUN_DIR, RUN_OUT, RUN_LOG, RUN_RC
run() {
  local fx=$1; shift
  RUN_DIR=$(mktemp -d); RUN_LOG="$RUN_DIR/curl.log"; : > "$RUN_LOG"
  RUN_OUT=$(cd "$RUN_DIR" && env PATH="$HERE/fakes:$PATH" FAKE_FIXTURES="$HERE/fixtures/$fx" FAKE_CURL_LOG="$RUN_LOG" \
    DD_URL=https://dd.example.test DD_API_TOKEN=secret-xyz DD_PRODUCT=demo DD_UPLOAD=true "$@" \
    bash "$SCAN" "${RUN_SRC-$RUN_DIR}" 2>&1); RUN_RC=$?
}
calls() { grep -c . "$RUN_LOG"; }
# call_has <test_title> <motif...> : l'appel pour ce titre contient tous les motifs
call_has() {
  local line; line=$(grep -E -- "test_title=$1( |\$)" "$RUN_LOG") || return 1
  shift; for p in "$@"; do grep -qF -- "$p" <<<"$line" || return 1; done
}

run normal
[ "$(calls)" = 3 ] && ok "uploads three reports" || ko "uploads three reports (got $(calls))"
call_has trivy-fs "scan_type=Trivy Scan" "verified=true" "group_by=component_name" "close_old_findings=true" "product_name=demo" "engagement_name=ci" "auto_create_context=true" \
  && ok "trivy-fs fields" || ko "trivy-fs fields"
call_has trivy-fs-sans-correctif "scan_type=Trivy Scan" "verified=false" && ok "trivy-fs-sans-correctif fields" || ko "trivy-fs-sans-correctif fields"
call_has semgrep "scan_type=Semgrep JSON Report" "verified=true" && ok "semgrep fields" || ko "semgrep fields"
grep -q "dd.example.test/api/v2/reimport-scan/" "$RUN_LOG" && ok "reimport endpoint" || ko "reimport endpoint"
grep -q "CVE-2099-0001" "$RUN_DIR/security-reports/trivy-fs-sans-correctif.json" && ok "unfixable cve in its own report" || ko "unfixable cve in its own report"

run normal DD_UPLOAD=false
[ "$(calls)" = 0 ] && [ -s "$RUN_DIR/security-reports/semgrep.json" ] && ok "no upload when DD_UPLOAD is false" || ko "no upload when DD_UPLOAD is false"

run empty
[ "$(calls)" = 3 ] && ok "empty report still uploaded" || ko "empty report still uploaded (got $(calls))"

run normal FAKE_CURL_STATUS=503
[ "$RUN_RC" = 0 ] && grep -qE '::warning::|##vso\[task.logissue type=warning\]' <<<"$RUN_OUT" && ok "upload failure does not fail" || ko "upload failure does not fail (rc=$RUN_RC)"

run normal FAKE_TRIVY_FAIL=1
[ "$RUN_RC" = 0 ] && ! grep -q "test_title=trivy" "$RUN_LOG" && grep -q "test_title=semgrep" "$RUN_LOG" \
  && ok "scanner failure skips its upload" || ko "scanner failure skips its upload (rc=$RUN_RC)"

run normal SCAN_IMAGES="ghcr.io/x/backend:1 ghcr.io/x/frontend@sha256:abc"
call_has trivy-image-backend "verified=true" && call_has trivy-image-frontend "verified=true" && call_has trivy-image-backend-sans-correctif "verified=false" \
  && [ "$(calls)" = 7 ] && ok "one test title per image" || ko "one test title per image (got $(calls))"

# Chemins relatifs au repo dans DefectDojo : un chemin absolu de l'agent (/azp/_work/1/s/…) change
# d'un agent à l'autre, et DefectDojo fermerait puis recréerait les failles (et leurs tickets).
SRC_DIR=$(mktemp -d); SG_LOG=$(mktemp)
RUN_SRC=$SRC_DIR run normal FAKE_SEMGREP_LOG="$SG_LOG"
[ "$(cat "$SG_LOG")" = "cwd=$SRC_DIR target=." ] && [ -s "$RUN_DIR/security-reports/semgrep.json" ] \
  && ok "semgrep runs in source dir with relative paths" || ko "semgrep runs in source dir with relative paths ($(cat "$SG_LOG"))"

RUN_SRC="" run normal SCAN_IMAGES="ghcr.io/x/backend:1"
[ "$RUN_RC" = 0 ] && [ "$(calls)" = 2 ] && ! grep -qE "test_title=(trivy-fs|semgrep)" "$RUN_LOG" \
  && ok "images only leaves code tests untouched" || ko "images only leaves code tests untouched (got $(calls))"

run normal
! grep -q "secret-xyz" <<<"$RUN_OUT" && ok "token never printed" || ko "token never printed"
! grep -q "secret-xyz" "$RUN_LOG" && ok "token not on curl command line" || ko "token not on curl command line"

[ "$RUN_RC" = 0 ] && ok "exit 0" || ko "exit 0"
exit "$fails"
