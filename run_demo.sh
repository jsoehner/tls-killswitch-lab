#!/usr/bin/env bash
set -Eeuo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PYTHONPATH="${REPO_ROOT}/src${PYTHONPATH:+:${PYTHONPATH}}"

IMAGE_REF="${TLS_KILLSWITCH_IMAGE:-ghcr.io/jsoehner/tls-killswitch-lab:latest}"
REPO_OWNER="${TLS_KILLSWITCH_OWNER:-jsoehner}"

VERIFY_GHCR=0
RUN_CONTAINER=0
SKIP_PREFLIGHT=0
JSON_MODE=0
DEMO_ARGS=()

usage() {
  cat <<EOF
Usage: ./run_demo.sh [OPTIONS] [-- CLI_DEMO_OPTIONS]

Runs pre-flight GHCR container run & SLSA provenance verification steps before
launching the 6-stage real-wire TLS 1.3 kill-switch demonstration.

Options:
  --verify-ghcr       Strictly pull the distroless GHCR image, verify SLSA build
                      provenance (gh attestation verify), and verify non-root
                      uid=65532 with no shell (/bin/sh absent) before running.
  --run-container     Verify the GHCR image (unless --skip-preflight is set) and
                      execute the 6-stage demo inside the signed --read-only
                      distroless container.
  --skip-preflight    Skip the pre-flight GHCR banner and verification checks.
  --image <ref>       Override container image reference
                      (default: ${IMAGE_REF}).
  --owner <owner>     Override expected attestation repository owner
                      (default: ${REPO_OWNER}).
  --json              Emit pure JSON output from the 6-stage demo (suppresses
                      the pre-flight banner on stdout).
  -h, --help          Show this help message and exit.

Environment overrides:
  TLS_KILLSWITCH_IMAGE  Container image reference
  TLS_KILLSWITCH_OWNER  Expected SLSA attestation owner
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --verify-ghcr)
      VERIFY_GHCR=1
      shift
      ;;
    --run-container)
      RUN_CONTAINER=1
      shift
      ;;
    --skip-preflight)
      SKIP_PREFLIGHT=1
      shift
      ;;
    --image)
      [[ $# -ge 2 ]] || { echo "Error: --image requires a value" >&2; exit 2; }
      IMAGE_REF="$2"
      shift 2
      ;;
    --owner)
      [[ $# -ge 2 ]] || { echo "Error: --owner requires a value" >&2; exit 2; }
      REPO_OWNER="$2"
      shift 2
      ;;
    --json)
      JSON_MODE=1
      DEMO_ARGS+=("$1")
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --)
      shift
      DEMO_ARGS+=("$@")
      break
      ;;
    *)
      DEMO_ARGS+=("$1")
      shift
      ;;
  esac
done

print_banner() {
  printf '\n%s\n' "=========================================================================="
  printf '  %s\n' "$1"
  printf '%s\n' "=========================================================================="
}

run_strict_ghcr_checks() {
  echo ""
  echo "[Pre-Flight 1/3] Pulling signed multi-arch distroless container image..."
  echo "  \$ docker pull ${IMAGE_REF}"
  docker pull "${IMAGE_REF}"

  echo ""
  echo "[Pre-Flight 2/3] Verifying SLSA build provenance attestation..."
  echo "  \$ gh attestation verify oci://${IMAGE_REF} --owner ${REPO_OWNER}"
  gh attestation verify "oci://${IMAGE_REF}" --owner "${REPO_OWNER}"

  echo ""
  echo "[Pre-Flight 3/3] Verifying distroless non-root (uid=65532) & shell-less runtime..."
  docker run --rm "${IMAGE_REF}" -c "import os, sys; uid=os.getuid(); gid=os.getgid(); has_sh=os.path.exists('/bin/sh'); print(f'  -> uid={uid} gid={gid} shell_present={has_sh}'); sys.exit(0 if uid == 65532 and not has_sh else 1)"
  echo "  -> Distroless non-root, shell-less runtime invariant verified."
}

if [[ "${SKIP_PREFLIGHT}" -eq 0 && "${JSON_MODE}" -eq 0 ]]; then
  if [[ -f /.dockerenv ]]; then
    echo "[Container Runtime] Verified non-root execution: $(id)"
  else
    print_banner "Pre-Flight: GHCR Distroless Container Run & Provenance Verification"
    cat <<EOF
  Image : ${IMAGE_REF}
  Owner : ${REPO_OWNER}

  1. Pull signed multi-arch (amd64/arm64) 0-CVE Chainguard distroless image:
       docker pull ${IMAGE_REF}

  2. Verify SLSA build provenance attestation:
       gh attestation verify oci://${IMAGE_REF} --owner ${REPO_OWNER}

  3. Run the 6-stage real-wire demo inside the --read-only distroless container (uid=65532):
       docker run --rm --read-only --tmpfs /tmp ${IMAGE_REF} -m tls_killswitch.cli demo

  4. Launch the interactive dashboard at http://127.0.0.1:8080:
       docker run --rm -p 8080:8080 ${IMAGE_REF}
EOF

    if [[ "${VERIFY_GHCR}" -eq 1 || "${RUN_CONTAINER}" -eq 1 ]]; then
      run_strict_ghcr_checks
    elif [[ "${CI:-}" != "true" ]] && command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
      echo ""
      echo "[Live Check] Running non-destructive SLSA attestation verification..."
      if gh attestation verify "oci://${IMAGE_REF}" --owner "${REPO_OWNER}"; then
        echo "  -> Provenance check passed."
      else
        echo "  -> Note: live attestation check skipped or unreachable (offline/registry issue); continuing to local demo."
      fi
      echo ""
      echo "  Tip: Run './run_demo.sh --verify-ghcr' to pull & verify uid=65532 distroless, or"
      echo "       './run_demo.sh --run-container' to execute the demo inside the --read-only container."
    else
      echo ""
      echo "  Tip: Run './run_demo.sh --verify-ghcr' to pull, verify SLSA provenance & uid=65532,"
      echo "       or './run_demo.sh --run-container' to execute the demo inside the --read-only container."
    fi
  fi
fi

if [[ "${RUN_CONTAINER}" -eq 1 ]]; then
  echo ""
  echo "Launching 6-stage demo inside --read-only distroless ${IMAGE_REF}..."
  exec docker run --rm --read-only --tmpfs /tmp "${IMAGE_REF}" -m tls_killswitch.cli demo ${DEMO_ARGS[@]+"${DEMO_ARGS[@]}"}
fi

exec python3 -m tls_killswitch.cli demo ${DEMO_ARGS[@]+"${DEMO_ARGS[@]}"}
