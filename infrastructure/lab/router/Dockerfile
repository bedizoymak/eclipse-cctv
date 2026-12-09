# Minimal Linux router used only by the CGNAT lab (iptables NAT inside its own network namespace;
# never touches the host firewall).
FROM alpine:3.22
RUN apk add --no-cache iptables iproute2 conntrack-tools tcpdump
COPY router.sh /router.sh
ENTRYPOINT ["/bin/sh", "/router.sh"]
