#!/usr/bin/env bash
# Installe Trivy et Semgrep (versions figées) dans <dossier-bin>, sans droits root ni pip préinstallé.
# Usage : install-tools.sh <dossier-bin>   puis ajouter <dossier-bin> au PATH.
set -euo pipefail
TRIVY_VERSION=v0.77.0
SEMGREP_VERSION=1.188.0
BIN=${1:?usage: install-tools.sh <dossier-bin>}
mkdir -p "$BIN"

if ! "$BIN/trivy" --version 2>/dev/null | grep -q "${TRIVY_VERSION#v}"; then
  curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b "$BIN" "$TRIVY_VERSION"
fi

# Semgrep est distribué par pip ; les agents ADO n'ont que python3 (sans pip ni venv) : pip amorcé en --user.
if ! python3 -m pip --version >/dev/null 2>&1; then
  curl -sfL https://bootstrap.pypa.io/get-pip.py | python3 - --user --quiet --break-system-packages
fi
python3 -m pip install --user --quiet --break-system-packages "semgrep==$SEMGREP_VERSION"
# semgrep relance pysemgrep par le PATH : les deux doivent être dans <dossier-bin>
for cmd in semgrep pysemgrep; do ln -sf "$(python3 -m site --user-base)/bin/$cmd" "$BIN/$cmd"; done

"$BIN/trivy" --version | head -1
PATH="$BIN:$PATH" semgrep --version
