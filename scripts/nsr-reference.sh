#!/usr/bin/env bash
# Run the nest-secure-resurrection (NSR) stack with Apple's `container` CLI — a hand
# translation of NSR's docker-compose.yml (no Compose support in `container`).
#
#   scripts/nsr-reference.sh up        start directory, pairing and app (gateway + API + wizard)
#                                      (NSR_SKIP_DIRECTORY=1: leave :11096 to our own directory)
#   scripts/nsr-reference.sh down      stop and remove them (data is kept)
#   scripts/nsr-reference.sh logs      follow the gateway/API logs
#   scripts/nsr-reference.sh token     print the Setup Portal access key
#
# Data (PKI, pairing DB, settings incl. fabric secret, WDM state) lives in
# reference/nsr-data — git-ignored; it holds private keys.
#
# NSR v1.1.1 image bug: python3-six is missing, so its OpenWeave Python binding (Entry Key
# check, enrollment) fails with "OpenWeave library is not available". The app container installs it.
#
# NSR v1.1.1 image bug: its pairing SQL uses unixepoch() (SQLite >= 3.38) but Ubuntu 22.04 ships
# 3.37.2, so binding the Guard to the account always fails ("Common:32" InternalServerProblem).
# We mount Debian 12's arm64 libsqlite3 3.40.1 into every container via LD_LIBRARY_PATH.
#
# Verified with container 1.1.0: each container is its own VM, so /dev/net/tun exists and
# IPv6 sysctls are writable; -p publishes TCP and UDP on 0.0.0.0; SQLite written in one
# container VM is visible to another through a shared bind mount (sequential access).
set -euo pipefail

IMAGE="${NSR_IMAGE:-ghcr.io/osahum/nest-secure-resurrection:latest}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DATA="${NSR_DATA_PATH:-$ROOT/reference/nsr-data}"
HOST_IP="${NSR_HOST_IP:-$(ipconfig getifaddr en0 || true)}"
RUNNER=/opt/nest-guard-enrollment/owner-service-v2/nsr_role_runner.py
OWNER=/var/lib/nest-guard-controller/owner-service-v2

LIB="$ROOT/reference/nsr-lib"
SQLITE_DEB_URL="https://deb.debian.org/debian/pool/main/s/sqlite3/libsqlite3-0_3.40.1-2+deb12u2_arm64.deb"
SQLITE_DEB_SHA256="a690f7f2aa6435bd1fd7cbbd2216acb9acbb8c48c9721f2c195766375439eb13"

ensure_sqlite() {
  [[ -e "$LIB/libsqlite3.so.0" ]] && return
  local tmp; tmp="$(mktemp -d)"
  curl -sfL -o "$tmp/sqlite.deb" "$SQLITE_DEB_URL"
  echo "$SQLITE_DEB_SHA256  $tmp/sqlite.deb" | shasum -a 256 -c - >/dev/null
  (cd "$tmp" && ar x sqlite.deb && tar -xf data.tar.*)
  mkdir -p "$LIB"
  cp -P "$tmp"/usr/lib/aarch64-linux-gnu/libsqlite3.so.0* "$LIB/"
  rm -rf "$tmp"
}

container_ip() {
  container inspect "$1" | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["status"]["networks"][0]["ipv4Address"].split("/")[0])'
}

up() {
  [[ -n "$HOST_IP" ]] || { echo "Set NSR_HOST_IP to this Mac's LAN address" >&2; exit 1; }
  mkdir -p "$DATA/owner-service-v2/"{directory,pairing,accounts}
  ensure_sqlite
  local libmount=(-v "$LIB:/opt/nsr-lib:ro" -e LD_LIBRARY_PATH=/opt/nsr-lib)
  echo "Server address advertised to the Guard: $HOST_IP (ports 11095 gateway, 11096 directory, 11097 pairing)"

  if [[ -z "${NSR_SKIP_DIRECTORY:-}" ]]; then
    container run -d --name nsr-directory --platform linux/arm64 \
      "${libmount[@]}" \
      -p 11096:11095/tcp -p 11096:11095/udp \
      -v "$DATA/owner-service-v2/directory:$OWNER/directory" \
      --entrypoint python3 "$IMAGE" "$RUNNER" --role directory
  fi

  container run -d --name nsr-pairing --platform linux/arm64 \
    "${libmount[@]}" \
    -p 11097:11095/tcp -p 11097:11095/udp \
    -v "$DATA/owner-service-v2/pairing:$OWNER/pairing" \
    -v "$DATA/owner-service-v2/accounts:$OWNER/accounts" \
    --entrypoint python3 "$IMAGE" "$RUNNER" --role pairing

  # OpenWeave accepts at most 2 TCP connections per source IP, and everything arriving through
  # `container`'s published ports appears to come from the vmnet gateway (192.168.64.1); the
  # forwarder also holds those connections open after the client closes. If the wizard's
  # health probes used the published ports they would use up both slots and the Guard's own
  # connections would be refused ("Too many connections"). Probe the containers directly instead.
  local dir_ip dir_port pair_ip
  # NSR_SKIP_DIRECTORY=1: our own directory (dist/tools/dev-server.js) serves :11096 on the host.
  if [[ -n "${NSR_SKIP_DIRECTORY:-}" ]]; then dir_ip="$HOST_IP"; dir_port=11096; else dir_ip="$(container_ip nsr-directory)"; dir_port=11095; fi
  pair_ip="$(container_ip nsr-pairing)"

  # Compose sets net.ipv6.conf.{all,default}.accept_dad=0 so the tunnel's ULAs are usable
  # immediately; `container` has no --sysctl, but root in the VM can write /proc/sys.
  container run -d --name nsr-app --platform linux/arm64 \
    "${libmount[@]}" \
    --cap-add CAP_NET_ADMIN \
    -p 11095:11095/tcp -p 11095:11095/udp -p 8420:8420/tcp \
    -v "$DATA:/var/lib/nest-guard-controller" \
    -e NSR_RUNTIME=compose \
    -e NSR_HOST_IP="$HOST_IP" \
    -e NSR_DIRECTORY_PORT=11096 -e NSR_GATEWAY_PORT=11095 -e NSR_PAIRING_PORT=11097 \
    -e NSR_PROBE_DIRECTORY="$dir_ip:$dir_port" -e NSR_PROBE_PAIRING="$pair_ip:11095" \
    -e NSR_PROBE_GATEWAY="127.0.0.1:11095" \
    -e NSR_HOMEKIT_ENABLED=0 -e NSR_GHOME_ENABLED=0 \
    --entrypoint /bin/sh "$IMAGE" -c \
    "for k in all default; do echo 0 > /proc/sys/net/ipv6/conf/\$k/accept_dad; echo 0 > /proc/sys/net/ipv6/conf/\$k/disable_ipv6; done; \
     python3 -c 'import six' 2>/dev/null || { apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-six; } >/dev/null 2>&1; \
     exec python3 $RUNNER --role gateway --with-api"

  echo
  echo "Setup Portal: http://localhost:8420   (localhost also allows Chrome Web Bluetooth)"
  echo "Access key:   $0 token   (appears a few seconds after start)"
}

down() {
  for n in nsr-app nsr-pairing nsr-directory; do
    container stop "$n" >/dev/null 2>&1 || true
    container rm "$n" >/dev/null 2>&1 || true
  done
  echo "stopped (data kept in $DATA)"
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  logs) container logs -f nsr-app ;;
  token) cat "$DATA/owner-service-v2/accounts/api-token" && echo ;;
  *) sed -n '2,10p' "$0"; exit 2 ;;
esac
