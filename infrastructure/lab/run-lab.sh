#!/usr/bin/env bash
# Eclipse CCTV CGNAT lab runner (synthetic video only). Usage: infrastructure/lab/run-lab.sh [up|test|down]
# Results: reports/lab/*.json + reports/lab/lab-results.md. Never touches other compose projects.
set -uo pipefail
cd "$(dirname "$0")"
REPO=$(cd ../.. && pwd)
OUT="$REPO/reports/lab"; mkdir -p "$OUT"
DC="docker compose -p eclipse-cctv-lab"
rnd() { head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32; }

secrets() {
  mkdir -p .secrets; chmod 700 .secrets 2>/dev/null || true
  [ -s .secrets/db_password ] || rnd > .secrets/db_password
  [ -s .secrets/turn_secret ] || rnd > .secrets/turn_secret
  [ -s .secrets/cam_password ] || rnd > .secrets/cam_password
  printf 'postgres://eclipse:%s@10.89.30.5:5432/eclipse?sslmode=disable' "$(cat .secrets/db_password)" > .secrets/database_url
  [ -f .secrets/enroll_token ] || : > .secrets/enroll_token
  cat > .secrets/mediamtx.yml <<YML
logLevel: warn
rtsp: true
rtspTransports: [tcp]
rtspAddress: :8554
rtmp: false
hls: false
webrtc: false
srt: false
api: false
metrics: false
playback: false
authMethod: internal
authInternalUsers:
  - user: any
    pass:
    ips: ['10.89.10.21/32']
    permissions: [{ action: publish }]
  - user: simuser
    pass: $(cat .secrets/cam_password)
    ips: ['10.89.10.0/24']
    permissions: [{ action: read }]
paths:
  all_others:
YML
}

client() { $DC exec -T client probe "$@" --state-dir /state/probe; }
owner() { $DC exec -T client probe "$@" --state-dir /state/owner; }
json_field() { sed -n "s/.*\"$1\": \"\{0,1\}\([^\",]*\)\"\{0,1\},\{0,1\}$/\1/p" | head -1; }

up() {
  secrets
  : > .secrets/enroll_token
  $DC build router >/dev/null 2>&1 || $DC build cgnat-router
  $DC up -d
  for i in $(seq 1 60); do $DC exec -T cloud wget -qO- http://127.0.0.1:18080/api/health >/dev/null 2>&1 && break; sleep 1; done
  TOK=$($DC exec -T cloud cloud setup-token 2>/dev/null | tr -d '\r' | tail -1)
  owner owner-bootstrap --token "$TOK" --email owner@lab.invalid --account "CGNAT Lab" >/dev/null
  ENR=$(owner owner-enroll | json_field token)
  printf '%s' "$ENR" > .secrets/enroll_token
  $DC up -d --force-recreate gateway
  for i in $(seq 1 60); do $DC logs gateway 2>&1 | grep -q '"connected to cloud"' && break; sleep 1; done
  : > .secrets/enroll_token
  CODE=$(owner owner-link | json_field code)
  client link --code "$CODE" >/dev/null
  PC=$($DC exec -T gateway gateway pair --role admin 2>/dev/null | tr -d '\r' | grep -o 'EC1\.[A-Za-z0-9_.]*' | head -1)
  client pair --code "$PC"
}

live() { # name extra-args...
  local name=$1; shift
  client live --cams LAB-01 --stream sub --secs 8 "$@" > "$OUT/$name.json" 2>&1
  printf '%-28s ok=%s pair=%s first_frame_ms=%s fps=%s loss=%s err=%s\n' "$name" \
    "$(json_field ok < "$OUT/$name.json")" "$(json_field ice_pair < "$OUT/$name.json")" \
    "$(json_field first_frame_ms < "$OUT/$name.json")" "$(json_field fps < "$OUT/$name.json")" \
    "$(json_field loss_pct < "$OUT/$name.json")" "$(json_field error < "$OUT/$name.json")"
}

wait_gw_connected() { # since-timestamp
  for i in $(seq 1 120); do
    if $DC logs --since "$1" gateway 2>&1 | grep -q '"connected to cloud"'; then echo "$i"; return 0; fi
    sleep 1
  done
  echo "timeout"; return 1
}

test_all() {
  {
  echo "# CGNAT lab results ($(date -u +%Y-%m-%dT%H:%M:%SZ))"
  echo; echo '```'
  echo "-- topology: gateway behind home NAT + carrier NAT; client behind its own NAT"
  $DC exec -T home-ns ip route | head -3
  echo "-- no inbound path: connecting from the client to the carrier NAT's public address (gateway API 18081, ICE 18555)"
  $DC exec -T client sh -c 'nc -z -w 3 10.89.0.2 18081 && echo REACHABLE || echo "blocked (no port forwarding)"'
  $DC exec -T client sh -c 'nc -z -w 3 10.89.10.10 18081 && echo REACHABLE || echo "blocked (private LAN not routable)"'
  echo "-- cone NAT on both sides"
  live cone-direct
  live cone-forced-relay --relay
  echo "-- MITM: cloud rewrites the gateway's signed answer"
  live mitm-sdp --tamper sdp
  live mitm-sig --tamper sig
  live mitm-attacker-key --tamper attacker-key
  echo "-- unauthorized device (linked to the account, never paired with the gateway)"
  $DC exec -T client sh -c 'rm -rf /state/stranger'
  CODE=$(owner owner-link | json_field code)
  $DC exec -T client probe link --state-dir /state/stranger --code "$CODE" >/dev/null 2>&1
  GW=$($DC exec -T gateway gateway id 2>/dev/null | tr -d '\r' | grep -o 'gw_[a-z0-9]*' | head -1)
  $DC exec -T client probe live --state-dir /state/stranger --gw "$GW" --cams LAB-01 --secs 3 > "$OUT/unauthorized.json" 2>&1
  echo "unauthorized: $(grep -o '"error": "[^"]*"' "$OUT/unauthorized.json" | head -1)"
  echo "-- symmetric carrier NAT (CGNAT with random port allocation)"
  T=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  CGNAT_MODE=symmetric $DC up -d cgnat-router >/dev/null 2>&1
  echo "gateway cloud reconnect after CGNAT re-map: $(wait_gw_connected "$T") s"
  live symmetric-auto
  live symmetric-forced-relay --relay
  CGNAT_MODE=cone $DC up -d cgnat-router >/dev/null 2>&1
  T=$(date -u +%Y-%m-%dT%H:%M:%SZ); echo "gateway reconnect after CGNAT restore: $(wait_gw_connected "$T") s"
  echo "-- cloud restart"
  T=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  $DC restart cloud >/dev/null 2>&1
  echo "gateway reconnect after cloud restart: $(wait_gw_connected "$T") s"
  live after-cloud-restart
  echo "-- Internet outage (carrier uplink cut 20 s)"
  T=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  docker network disconnect eclipse-cctv-lab_lab_inet eclipse-cctv-lab-cgnat-router-1
  sleep 20
  docker network connect --ip 10.89.0.2 eclipse-cctv-lab_lab_inet eclipse-cctv-lab-cgnat-router-1
  echo "gateway reconnect after outage: $(wait_gw_connected "$T") s"
  live after-outage
  echo "-- revocation: gateway-side revoke of the probe via admin RPC, then live must fail"
  client rpc --method devices.revoke --params "{\"id\":\"$(client id 2>/dev/null | tr -d '\r' | grep -o 'dev_[a-z0-9]*' | head -1)\"}" > "$OUT/revoke.json" 2>&1
  echo "revoke receipt: $(grep -o '"receipt"' "$OUT/revoke.json" | head -1) $(grep -o '"error": "[^"]*"' "$OUT/revoke.json" | head -1)"
  live after-revoke
  echo '```'
  } | tee "$OUT/lab-results.md"
}

case "${1:-test}" in
  up) up ;;
  test) test_all ;;
  all) up && test_all ;;
  down) $DC down -v --remove-orphans ;;
esac
