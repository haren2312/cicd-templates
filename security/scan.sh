#!/usr/bin/env bash
# Analyse de sécurité : Trivy (dépendances, secrets, configuration, images) et Semgrep (code),
# puis envoi des rapports à DefectDojo par reimport-scan. Ne fait jamais échouer le build.
#
# Usage : scan.sh <dossier-source>   (dossier vide "" : images seules, sans analyse du code)
# Environnement :
#   DD_URL, DD_API_TOKEN, DD_PRODUCT  DefectDojo (le produit doit exister, avec son engagement)
#   DD_ENGAGEMENT                     engagement (défaut : ci)
#   DD_UPLOAD                         true pour envoyer (branche par défaut seulement) ; défaut false
#   SCAN_IMAGES                       images locales à analyser, séparées par des espaces (optionnel)
#   SCAN_OUTPUT_DIR                   dossier des rapports (défaut : ./security-reports)
#
# auto_create_context=true : le premier envoi crée le test (sinon « A test could not be found! ») ;
# un produit inconnu est refusé (400), il n'est jamais créé.
# Le reimport ferme dans DefectDojo les failles absentes du nouveau rapport : un rapport vide
# est donc envoyé, mais jamais celui d'un outil en échec (il fermerait tout à tort).
set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
[ $# -ge 1 ] || { echo "usage: scan.sh <dossier-source>" >&2; exit 2; }
SRC=$1
OUT=${SCAN_OUTPUT_DIR:-./security-reports}
ENGAGEMENT=${DD_ENGAGEMENT:-ci}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)   # absolu : Semgrep tourne depuis le dossier source

warn() {
  if [ -n "${TF_BUILD:-}" ]; then echo "##vso[task.logissue type=warning]$*"; else echo "::warning::$*"; fi
}

# upload <rapport> <scan_type> <test_title> <verified> [group_by]
upload() {
  [ "${DD_UPLOAD:-false}" = true ] || return 0
  local file=$1 scan_type=$2 title=$3 verified=$4 group=${5:-} code
  local -a extra=()
  [ -n "$group" ] && extra=(-F "group_by=$group")
  # Jeton passé par un en-tête lu depuis un descripteur : absent des logs et de la ligne de commande.
  code=$(curl -sS -o "$OUT/upload-$title.log" -w '%{http_code}' -X POST "$DD_URL/api/v2/reimport-scan/" \
    -H @<(printf 'Authorization: Token %s\n' "$DD_API_TOKEN") \
    -F "file=@$file" -F "scan_type=$scan_type" -F "product_name=$DD_PRODUCT" -F "engagement_name=$ENGAGEMENT" \
    -F "test_title=$title" -F "active=true" -F "verified=$verified" -F "minimum_severity=Info" \
    -F "close_old_findings=true" -F "auto_create_context=true" "${extra[@]}")
  case $code in
    2*) echo "Envoyé à DefectDojo : $title ($code)" ;;
    *)  warn "Envoi à DefectDojo en échec pour $title (HTTP ${code:-aucune réponse}) : voir $OUT/upload-$title.log" ;;
  esac
}

# trivy_report <nom> <trivy args...> : lance Trivy, sépare les CVE sans correctif, envoie les deux rapports
trivy_report() {
  local name=$1; shift
  if ! trivy "$@" --format json --output "$OUT/$name-brut.json" --exit-code 0; then
    warn "Trivy en échec pour $name : rapport non envoyé"
    return 0
  fi
  python3 "$HERE/split_trivy.py" "$OUT/$name-brut.json" "$OUT/$name.json" "$OUT/$name-sans-correctif.json" || {
    warn "Rapport Trivy illisible pour $name : non envoyé"
    return 0
  }
  upload "$OUT/$name.json" "Trivy Scan" "$name" true component_name
  upload "$OUT/$name-sans-correctif.json" "Trivy Scan" "$name-sans-correctif" false component_name
}

# Sans dossier source (job de build d'images), ne rien envoyer pour le code : un rapport vide
# fermerait les failles trouvées par le job d'analyse du code.
if [ -n "$SRC" ]; then
  trivy_report trivy-fs fs --scanners vuln,secret,misconfig "$SRC"

  # Depuis le dossier source, cible « . » : chemins relatifs au repo, stables d'un agent à l'autre
  # (sinon DefectDojo fermerait et recréerait les failles quand le dossier de travail change).
  if (cd "$SRC" && semgrep scan --config p/default --metrics off --json --output "$OUT/semgrep.json" .); then
    upload "$OUT/semgrep.json" "Semgrep JSON Report" semgrep true
  else
    warn "Semgrep en échec : rapport non envoyé"
  fi
fi

for image in ${SCAN_IMAGES:-}; do
  # ghcr.io/org/backend:1.2.3 ou …/backend@sha256:… → backend
  name=${image%%@*}; name=${name##*/}; name=${name%%:*}
  trivy_report "trivy-image-$name" image --scanners vuln "$image"
done

exit 0
