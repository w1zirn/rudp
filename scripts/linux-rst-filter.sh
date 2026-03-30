#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  linux-rst-filter.sh enable [--client-port PORT] [--server-port PORT]
  linux-rst-filter.sh restore [--client-port PORT] [--server-port PORT]
  linux-rst-filter.sh show [--client-port PORT] [--server-port PORT]

Options:
  --client-port PORT  Raw client source port to protect. Use 0 to skip. Default: 40000
  --server-port PORT  Raw server listen port to protect. Use 0 to skip. Default: 9000
  -h, --help          Show this message
EOF
}

require_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    echo "run this script as root, for example: sudo $0 $*" >&2
    exit 1
  fi
}

require_iptables() {
  if ! command -v iptables >/dev/null 2>&1; then
    echo "iptables is required but not found in PATH" >&2
    exit 1
  fi
}

port_is_valid() {
  local port="$1"
  [[ "${port}" =~ ^[0-9]+$ ]] || return 1
  (( port >= 0 && port <= 65535 ))
}

iptables_rule_exists() {
  local port="$1"
  iptables -C OUTPUT -p tcp --tcp-flags RST RST --sport "${port}" -j DROP >/dev/null 2>&1
}

add_rule() {
  local port="$1"
  if (( port == 0 )); then
    return 0
  fi

  if ! iptables_rule_exists "${port}"; then
    iptables -I OUTPUT -p tcp --tcp-flags RST RST --sport "${port}" -j DROP
    echo "added OUTPUT drop rule for tcp rst sport ${port}"
  else
    echo "rule already exists for tcp rst sport ${port}"
  fi
}

delete_rule() {
  local port="$1"
  if (( port == 0 )); then
    return 0
  fi

  while iptables_rule_exists "${port}"; do
    iptables -D OUTPUT -p tcp --tcp-flags RST RST --sport "${port}" -j DROP
    echo "deleted OUTPUT drop rule for tcp rst sport ${port}"
  done
}

show_rules() {
  local matched=0

  if (( CLIENT_PORT > 0 )) && iptables_rule_exists "${CLIENT_PORT}"; then
    echo "client rule exists for port ${CLIENT_PORT}"
    matched=1
  fi

  if (( SERVER_PORT > 0 )) && iptables_rule_exists "${SERVER_PORT}"; then
    echo "server rule exists for port ${SERVER_PORT}"
    matched=1
  fi

  if (( matched == 0 )); then
    echo "no matching rules found"
  fi

  echo
  iptables -S OUTPUT | grep -- '--tcp-flags RST RST' || true
}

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

CLIENT_PORT=40000
SERVER_PORT=9000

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

if ! port_is_valid "${CLIENT_PORT}"; then
  echo "invalid client port: ${CLIENT_PORT}" >&2
  exit 1
fi

if ! port_is_valid "${SERVER_PORT}"; then
  echo "invalid server port: ${SERVER_PORT}" >&2
  exit 1
fi

case "${COMMAND}" in
  enable)
    require_iptables
    require_root "${COMMAND}"
    if (( CLIENT_PORT == 0 && SERVER_PORT == 0 )); then
      echo "nothing to do: both client and server ports are disabled" >&2
      exit 1
    fi
    add_rule "${CLIENT_PORT}"
    add_rule "${SERVER_PORT}"
    ;;
  restore)
    require_iptables
    require_root "${COMMAND}"
    delete_rule "${CLIENT_PORT}"
    delete_rule "${SERVER_PORT}"
    ;;
  show)
    require_iptables
    show_rules
    ;;
  *)
    echo "unknown command: ${COMMAND}" >&2
    usage
    exit 1
    ;;
esac
