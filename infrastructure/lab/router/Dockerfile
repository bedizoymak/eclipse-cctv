# Minimal Linux router used only by the CGNAT lab (iptables NAT inside its own network namespace;
# never touches the host firewall).
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache iptables iproute2 conntrack-tools tcpdump
COPY router.sh /router.sh
ENTRYPOINT ["/bin/sh", "/router.sh"]
