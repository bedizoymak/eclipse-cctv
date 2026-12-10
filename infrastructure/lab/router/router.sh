#!/bin/sh
# ROLE=router: NAT from LAN_NET to the interface on WAN_NET, optional default route.
# ROLE=host:   just set a default route via DEFAULT_VIA (namespace shared by an unprivileged app).
# NAT_MODE=cone (endpoint-independent mapping, Linux default port preservation)
#         =symmetric (--random-fully: new external port per destination -> hole punching fails, TURN needed)
set -eu
iface_for() { ip -o -4 addr show | awk -v p="$1" 'index($4, p) == 1 { print $2; exit }'; }
# No path to the real Internet: either a lab default route or none at all (Docker's bridge gateway
# would otherwise give the lab Internet access).
if [ -n "${DEFAULT_VIA:-}" ]; then
  ip route replace default via "$DEFAULT_VIA"
else
  ip route del default 2>/dev/null || true
fi
LAB_NETS="${LAB_NETS:-10.89.0.0/16,100.64.0.0/10}"
if [ "${ROLE:-router}" = "router" ]; then
  WAN_IF=$(iface_for "$WAN_PREFIX")
  [ -n "$WAN_IF" ] || { echo "no interface for $WAN_PREFIX"; exit 1; }
  # Like a real router: nothing on the router itself is reachable from the WAN. Without this, an
  # unsolicited inbound ICE check to the router's address is accepted locally, conntrack confirms
  # it, and the later outbound hole-punch packet clashes with it and gets a new external port.
  iptables -F INPUT
  iptables -A INPUT -i "$WAN_IF" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  iptables -A INPUT -i "$WAN_IF" -j DROP
  iptables -t nat -F POSTROUTING
  iptables -P FORWARD DROP
  iptables -F FORWARD
  # LAN -> WAN allowed; WAN -> LAN only for established flows (no port forwarding = no inbound ports)
  iptables -A FORWARD -o "$WAN_IF" -d "$LAB_NETS" -j ACCEPT
  iptables -A FORWARD -i "$WAN_IF" -s "$LAB_NETS" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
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
