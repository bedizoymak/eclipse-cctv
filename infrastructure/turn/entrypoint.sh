#!/bin/sh
# Generates the coturn config from the mounted secret, then runs turnserver.
# TURN only relays DTLS-SRTP ciphertext; it never terminates media encryption.
set -eu
SECRET="$(cat /run/secrets/turn_secret)"
CONF=/tmp/turnserver.conf
umask 077
cat > "$CONF" <<EOF
listening-port=3478
fingerprint
use-auth-secret
static-auth-secret=${SECRET}
realm=${TURN_REALM:-eclipse.local}
min-port=49160
max-port=49200
no-cli
no-tls
no-dtls
no-multicast-peers
no-software-attribute
stale-nonce=600
user-quota=24
total-quota=400
max-bps=8000000
# Protect private networks (camera LAN!) from TURN relay abuse. The dev/lab Docker range
# 10.88.0.0/16 is allowed explicitly so the containerised gateway is reachable.
allowed-peer-ip=${TURN_ALLOWED_PEERS:-10.88.0.0-10.88.255.255}
denied-peer-ip=0.0.0.0-0.255.255.255
denied-peer-ip=10.0.0.0-10.255.255.255
denied-peer-ip=100.64.0.0-100.127.255.255
denied-peer-ip=127.0.0.0-127.255.255.255
denied-peer-ip=169.254.0.0-169.254.255.255
denied-peer-ip=172.16.0.0-172.31.255.255
denied-peer-ip=192.168.0.0-192.168.255.255
denied-peer-ip=224.0.0.0-255.255.255.255
log-file=stdout
simple-log
EOF
exec turnserver -c "$CONF" ${TURN_EXTRA_ARGS:-}
