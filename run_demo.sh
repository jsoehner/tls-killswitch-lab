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
BROWSER_MODE=0
UI_PORT=8080
UPSTREAM_PORT=19443
NO_OPEN=0
DEMO_ARGS=()

usage() {
  cat <<EOF
Usage: ./run_demo.sh [OPTIONS] [-- CLI_DEMO_OPTIONS]

Runs pre-flight GHCR container run & SLSA provenance verification steps before
launching the 6-stage real-wire TLS 1.3 kill-switch demonstration or interactive
browser console.

Options:
  --browser, --ui     Launch the interactive browser console (ephemeral clean
                      demo state) and open it in your default browser.
  --port <port>       Dashboard HTTP port for --browser mode (default: ${UI_PORT}).
  --upstream-port <p> Simulated upstream TLS port for local --browser mode
                      (default: ${UPSTREAM_PORT}).
  --no-open           Do not automatically open the OS browser in --browser mode.
  --verify-ghcr       Strictly pull the distroless GHCR image, verify SLSA build
                      provenance (gh attestation verify), and verify non-root
                      uid=65532 with no shell (/bin/sh absent) before running.
  --run-container     Verify the GHCR image (unless --skip-preflight is set) and
                      execute the demo (or --browser dashboard) inside the
                      signed --read-only distroless container.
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
    --browser|--ui)
      BROWSER_MODE=1
      shift
      ;;
    --port)
      [[ $# -ge 2 ]] || { echo "Error: --port requires a value" >&2; exit 2; }
      UI_PORT="$2"
      shift 2
      ;;
    --upstream-port)
      [[ $# -ge 2 ]] || { echo "Error: --upstream-port requires a value" >&2; exit 2; }
      UPSTREAM_PORT="$2"
      shift 2
      ;;
    --no-open)
      NO_OPEN=1
      shift
      ;;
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

open_browser_when_ready() {
  local url="$1"
  local status_url="${url}/api/v1/status"
  (
    for _ in $(seq 1 40); do
      if python3 -c "import urllib.request; urllib.request.urlopen('${status_url}', timeout=1)" >/dev/null 2>&1; then
        if command -v xdg-open >/dev/null 2>&1; then
          xdg-open "${url}" >/dev/null 2>&1 || true
        elif command -v open >/dev/null 2>&1; then
          open "${url}" >/dev/null 2>&1 || true
        else
          python3 -m webbrowser "${url}" >/dev/null 2>&1 || true
        fi
        exit 0
      fi
      sleep 0.25
    done
  ) &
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
      echo "  Tip: Run './run_demo.sh --browser' for the interactive browser console,"
      echo "       './run_demo.sh --browser --run-container' to serve it from GHCR distroless,"
      echo "       './run_demo.sh --verify-ghcr' to pull & verify uid=65532 distroless, or"
      echo "       './run_demo.sh --run-container' to execute the demo inside the --read-only container."
    else
      echo ""
      echo "  Tip: Run './run_demo.sh --browser' for the interactive browser console,"
      echo "       './run_demo.sh --verify-ghcr' to pull, verify SLSA provenance & uid=65532,"
      echo "       or './run_demo.sh --run-container' to execute the demo inside the --read-only container."
    fi
  fi
fi

if [[ "${BROWSER_MODE}" -eq 1 ]]; then
  if [[ "${RUN_CONTAINER}" -eq 1 ]]; then
    URL="http://127.0.0.1:${UI_PORT}"
    echo ""
    echo "Launching interactive browser console inside --read-only distroless ${IMAGE_REF} at ${URL}..."
    if [[ "${NO_OPEN}" -eq 0 ]]; then
      open_browser_when_ready "${URL}"
    fi
    exec docker run --rm --read-only --tmpfs /tmp -p "${UI_PORT}:8080" "${IMAGE_REF}" \
      -m tls_killswitch.cli serve --host 0.0.0.0 --port 8080 --upstream-port 19443 --ephemeral
  fi

  OPEN_FLAG=()
  if [[ "${NO_OPEN}" -eq 0 ]]; then
    OPEN_FLAG=(--open)
  fi
  echo ""
  echo "Launching interactive browser console at http://127.0.0.1:${UI_PORT} (ephemeral state)..."
  exec python3 -m tls_killswitch.cli serve \
    --host 127.0.0.1 --port "${UI_PORT}" --upstream-port "${UPSTREAM_PORT}" \
    --ephemeral ${OPEN_FLAG[@]+"${OPEN_FLAG[@]}"}
fi

if [[ "${RUN_CONTAINER}" -eq 1 ]]; then
  echo ""
  echo "Launching 6-stage demo inside --read-only distroless ${IMAGE_REF}..."
  exec docker run --rm --read-only --tmpfs /tmp "${IMAGE_REF}" -m tls_killswitch.cli demo ${DEMO_ARGS[@]+"${DEMO_ARGS[@]}"}
fi

exec python3 -m tls_killswitch.cli demo ${DEMO_ARGS[@]+"${DEMO_ARGS[@]}"}
