#!/bin/sh
# ROLE=router: NAT from LAN_NET to the interface on WAN_NET, optional default route.
# ROLE=host:   just set a default route via DEFAULT_VIA (namespace shared by an unprivileged app).
# NAT_MODE=cone (endpoint-independent mapping, Linux default port preservation)
#         =symmetric (--random-fully: new external port per destination -> hole punching fails, TURN needed)
set -eu
iface_for() { ip -o -4 addr show | awk -v p="$1" 'index($4, p) == 1 { print $2; exit }'; }
if [ -n "${DEFAULT_VIA:-}" ]; then
  ip route replace default via "$DEFAULT_VIA"
fi
if [ "${ROLE:-router}" = "router" ]; then
  WAN_IF=$(iface_for "$WAN_PREFIX")
  [ -n "$WAN_IF" ] || { echo "no interface for $WAN_PREFIX"; exit 1; }
  iptables -t nat -F POSTROUTING
  iptables -P FORWARD DROP
  iptables -F FORWARD
  # LAN -> WAN allowed; WAN -> LAN only for established flows (no port forwarding = no inbound ports)
  iptables -A FORWARD -o "$WAN_IF" -j ACCEPT
  iptables -A FORWARD -i "$WAN_IF" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  if [ "${NAT_MODE:-cone}" = "symmetric" ]; then
    iptables -t nat -A POSTROUTING -o "$WAN_IF" -j MASQUERADE --random-fully
  else
    iptables -t nat -A POSTROUTING -o "$WAN_IF" -j MASQUERADE
  fi
  echo "router up: wan=$WAN_IF mode=${NAT_MODE:-cone} default=${DEFAULT_VIA:-none}"
else
  echo "host namespace up: default via ${DEFAULT_VIA:-none}"
fi
ip route
trap 'exit 0' TERM INT
while true; do sleep 3600 & wait $!; done
