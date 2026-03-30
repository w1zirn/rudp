#!/usr/bin/env bash
set -euo pipefail

readonly STATE_FILE="${STATE_FILE:-/tmp/rudp-macos-pf.state}"
readonly TMP_CONF="${TMP_CONF:-/tmp/rudp.pf.conf}"

usage() {
  cat <<'EOF'
Usage:
  macos-pf.sh enable-loopback [--client-port PORT] [--server-port PORT]
  macos-pf.sh enable-iface --iface IFACE [--client-port PORT] [--server-port PORT]
  macos-pf.sh restore
  macos-pf.sh show

Options:
  --client-port PORT  Raw client source port to protect. Use 0 to skip. Default: 40000
  --server-port PORT  Raw server listen port to protect. Use 0 to skip. Default: 9000
  --iface IFACE       Interface name for non-loopback rules, for example: en0
  -h, --help          Show this message
EOF
}

require_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    echo "run this script as root, for example: sudo $0 $*" >&2
    exit 1
  fi
}

port_is_valid() {
  local port="$1"
  [[ "${port}" =~ ^[0-9]+$ ]] || return 1
  (( port >= 0 && port <= 65535 ))
}

pf_is_enabled() {
  pfctl -s info 2>/dev/null | grep -q '^Status: Enabled'
}

save_state() {
  local was_enabled="$1"
  cat > "${STATE_FILE}" <<EOF
was_enabled=${was_enabled}
mode=${MODE}
iface=${IFACE}
client_port=${CLIENT_PORT}
server_port=${SERVER_PORT}
tmp_conf=${TMP_CONF}
EOF
}

append_loopback_rules() {
  if (( CLIENT_PORT > 0 )); then
    cat >> "${TMP_CONF}" <<EOF

# Drop kernel-generated TCP RST for the raw client on loopback.
block drop out quick on lo0 inet proto tcp from 127.0.0.1 port ${CLIENT_PORT} to any flags R/R
EOF
  fi

  if (( SERVER_PORT > 0 )); then
    cat >> "${TMP_CONF}" <<EOF

# Drop kernel-generated TCP RST for the raw server on loopback.
block drop out quick on lo0 inet proto tcp from 127.0.0.1 port ${SERVER_PORT} to any flags R/R
EOF
  fi
}

append_iface_rules() {
  if (( CLIENT_PORT > 0 )); then
    cat >> "${TMP_CONF}" <<EOF

# Drop kernel-generated TCP RST for the raw client.
block drop out quick on ${IFACE} inet proto tcp from any port ${CLIENT_PORT} to any flags R/R
EOF
  fi

  if (( SERVER_PORT > 0 )); then
    cat >> "${TMP_CONF}" <<EOF

# Drop kernel-generated TCP RST for the raw server.
block drop out quick on ${IFACE} inet proto tcp from any port ${SERVER_PORT} to any flags R/R
EOF
  fi
}

build_loopback_conf() {
  grep -v '^[[:space:]]*set skip on lo0[[:space:]]*$' /etc/pf.conf > "${TMP_CONF}"
  append_loopback_rules
}

build_iface_conf() {
  cp /etc/pf.conf "${TMP_CONF}"
  append_iface_rules
}

load_rules() {
  local was_enabled=0
  if pf_is_enabled; then
    was_enabled=1
  fi

  pfctl -nf "${TMP_CONF}"
  pfctl -f "${TMP_CONF}"
  if (( was_enabled == 0 )); then
    pfctl -E >/dev/null 2>&1 || pfctl -e >/dev/null
  fi
  save_state "${was_enabled}"
}

restore_rules() {
  require_root "$@"
  pfctl -f /etc/pf.conf

  if [[ -f "${STATE_FILE}" ]]; then
    # shellcheck disable=SC1090
    source "${STATE_FILE}"
    if [[ "${was_enabled:-1}" == "0" ]]; then
      pfctl -d
    fi
  fi

  rm -f "${STATE_FILE}" "${TMP_CONF}"
  echo "restored /etc/pf.conf"
}

show_rules() {
  pfctl -s info || true
  echo
  pfctl -sr | grep 'flags R/R' || true
}

MODE=""
IFACE=""
CLIENT_PORT=40000
SERVER_PORT=9000

COMMAND="${1:-}"
if [[ -z "${COMMAND}" ]]; then
  usage
  exit 1
fi

if [[ "${COMMAND}" == "-h" || "${COMMAND}" == "--help" ]]; then
  usage
  exit 0
fi

shift

while [[ $# -gt 0 ]]; do
  case "$1" in
    --client-port)
      CLIENT_PORT="${2:-}"
      shift 2
      ;;
    --server-port)
      SERVER_PORT="${2:-}"
      shift 2
      ;;
    --iface)
      IFACE="${2:-}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      usage
      exit 1
      ;;
  esac
done

case "${COMMAND}" in
  enable-loopback)
    MODE="loopback"
    ;;
  enable-iface)
    MODE="iface"
    ;;
  restore)
    restore_rules
    exit 0
    ;;
  show)
    show_rules
    exit 0
    ;;
  *)
    echo "unknown command: ${COMMAND}" >&2
    usage
    exit 1
    ;;
esac

require_root "${COMMAND}"

if ! port_is_valid "${CLIENT_PORT}"; then
  echo "invalid client port: ${CLIENT_PORT}" >&2
  exit 1
fi

if ! port_is_valid "${SERVER_PORT}"; then
  echo "invalid server port: ${SERVER_PORT}" >&2
  exit 1
fi

if (( CLIENT_PORT == 0 && SERVER_PORT == 0 )); then
  echo "nothing to do: both client and server ports are disabled" >&2
  exit 1
fi

if [[ "${MODE}" == "iface" && -z "${IFACE}" ]]; then
  echo "--iface is required for enable-iface" >&2
  exit 1
fi

case "${MODE}" in
  loopback)
    build_loopback_conf
    ;;
  iface)
    build_iface_conf
    ;;
esac

load_rules
echo "loaded PF rules from ${TMP_CONF}"
