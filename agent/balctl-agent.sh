#!/usr/bin/env bash
set -euo pipefail

SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_PATH="/etc/balctl/agent.env"
API_BASE="https://serversctl.com"
AGENT_CDN_ORIGIN="https://download.serversctl.com"
UPDATE_URL="${API_BASE}/agent/production/agent.zip"
HOSTNAME_VALUE=""
SECRET_VALUE=""
DO_ENROL=0
PROVISION_HAPROXY=0

usage() {
  cat <<'EOF'
Usage:
  sudo ./balctl-agent.sh --enrol --key <48-hex-secret> --hostname <enrolled-hostname> [options]

Options:
  --enrol, --enroll          Write /etc/balctl/agent.env and install/start service
  --key <secret>             Enrollment secret shown in UI modal (48 hex chars)
  --hostname <name>          Must match enrolled hostname exactly
  --api-base <url>           Control-plane base URL (default https://serversctl.com)
  --update-url <url>         Agent zip URL used by --update (default download.serversctl.com)
  --provision-haproxy        Set BALCTL_PROVISION_HAPROXY=1 in env
  --help                     Show this help
EOF
}

require_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    echo "This command needs root (use sudo)." >&2
    exit 2
  fi
}

is_hex48() {
  [[ "$1" =~ ^[0-9a-fA-F]{48}$ ]]
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --enrol|--enroll)
      DO_ENROL=1
      shift
      ;;
    --key|--secret|--key-from-ui)
      SECRET_VALUE="${2:-}"
      shift 2
      ;;
    --hostname)
      HOSTNAME_VALUE="${2:-}"
      shift 2
      ;;
    --api-base)
      API_BASE="${2:-}"
      shift 2
      ;;
    --update-url)
      UPDATE_URL="${2:-}"
      shift 2
      ;;
    --provision-haproxy)
      PROVISION_HAPROXY=1
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage
      exit 2
      ;;
  esac
done

if [[ "${DO_ENROL}" -ne 1 ]]; then
  usage
  exit 2
fi

if [[ -z "${SECRET_VALUE}" ]]; then
  echo "Missing --key <48-hex-secret>" >&2
  exit 2
fi
if ! is_hex48 "${SECRET_VALUE}"; then
  echo "Invalid enrollment secret (expected 48 hex chars)." >&2
  exit 2
fi
if [[ -z "${HOSTNAME_VALUE}" ]]; then
  echo "Missing --hostname <enrolled-hostname>" >&2
  exit 2
fi
if [[ "${API_BASE}" != https://* ]]; then
  echo "--api-base must start with https:// (got: ${API_BASE})" >&2
  exit 2
fi
if [[ "${UPDATE_URL}" != https://* ]]; then
  echo "--update-url must start with https:// (got: ${UPDATE_URL})" >&2
  exit 2
fi

require_root

mkdir -p /etc/balctl
{
  echo "BALCTL_ENROLLMENT_SECRET=${SECRET_VALUE}"
  echo "BALCTL_API_BASE=${API_BASE}"
  echo "BALCTL_HOSTNAME=${HOSTNAME_VALUE}"
  echo "BALCTL_UPDATE_URL=${UPDATE_URL}"
  if [[ "${PROVISION_HAPROXY}" -eq 1 ]]; then
    echo "BALCTL_PROVISION_HAPROXY=1"
  fi
} > "${ENV_PATH}"
chmod 600 "${ENV_PATH}"

# Best-effort: align OS hostname with enrollment identity (heartbeat still uses BALCTL_HOSTNAME if this fails).
if command -v hostnamectl >/dev/null 2>&1; then
  target_lc="$(printf '%s' "${HOSTNAME_VALUE}" | tr '[:upper:]' '[:lower:]')"
  current_fq_lc="$(hostname -f 2>/dev/null | tr '[:upper:]' '[:lower:]' || true)"
  current_lc="$(hostname -s 2>/dev/null | tr '[:upper:]' '[:lower:]' || hostname 2>/dev/null | tr '[:upper:]' '[:lower:]' || true)"
  if [[ -n "${target_lc}" && "${target_lc}" != "${current_fq_lc}" && "${target_lc}" != "${current_lc}" ]]; then
    hostnamectl set-hostname "${HOSTNAME_VALUE}" || echo "WARN: hostnamectl set-hostname failed (agent will retry on service start)" >&2
  fi
fi

if [[ ! -f "${SELF_DIR}/balctl_heartbeat.py" ]]; then
  echo "balctl_heartbeat.py not found next to balctl-agent.sh. Run from extracted agent bundle folder." >&2
  exit 1
fi

resolve_python() {
  local c path
  for c in python3 python3.12 python3.11 python3.10 python3.9; do
    path="$(command -v "${c}" 2>/dev/null || true)"
    if [[ -n "${path}" ]] && "${path}" -c 'import sys; sys.exit(0 if sys.version_info[:2] >= (3, 9) else 1)' 2>/dev/null; then
      printf '%s\n' "${path}"
      return 0
    fi
  done
  echo "Python 3.9+ required but not found. On Alma/RHEL 8 try: sudo dnf install -y python39" >&2
  return 1
}

PYTHON_BIN="$(resolve_python)" || exit 1

"${PYTHON_BIN}" "${SELF_DIR}/balctl_heartbeat.py" --version
"${PYTHON_BIN}" "${SELF_DIR}/balctl_heartbeat.py" --install-local "${SELF_DIR}"
systemctl enable balctl-heartbeat.service
systemctl restart balctl-heartbeat.service
systemctl status balctl-heartbeat.service --no-pager || true

echo
echo "Enrollment complete for host: ${HOSTNAME_VALUE}"
echo "Env written to: ${ENV_PATH}"
