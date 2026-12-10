#!/bin/sh
# Installs the tools secagent orchestrates (Linux x86_64). Pinned versions: bump them on purpose,
# after running the test suite against the new version (tests/test_tools.py runs the real tools).
# Used by the Dockerfile and by CI jobs that do not use the secagent image.
set -eu
GITLEAKS=8.30.1; OSV=2.7.1; TRIVY=0.76.2
BIN=${BIN:-/usr/local/bin}
pip install -q "semgrep==1.189.0" "bandit[sarif]==1.9.4" "pip-audit==2.10.1" nbstripout pre-commit
curl -sSfL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS}/gitleaks_${GITLEAKS}_linux_x64.tar.gz" | tar -xz -C "$BIN" gitleaks
curl -sSfL -o "$BIN/osv-scanner" "https://github.com/google/osv-scanner/releases/download/v${OSV}/osv-scanner_linux_amd64"
curl -sSfL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY}/trivy_${TRIVY}_Linux-64bit.tar.gz" | tar -xz -C "$BIN" trivy
chmod +x "$BIN/gitleaks" "$BIN/osv-scanner" "$BIN/trivy"
echo "tools installed: gitleaks $GITLEAKS · osv-scanner $OSV · trivy $TRIVY · semgrep · bandit · pip-audit"
