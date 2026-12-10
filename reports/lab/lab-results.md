# CGNAT lab results (2026-12-10T03:26:05Z)

```
-- topology: gateway behind home NAT + carrier NAT; client behind its own NAT
default via 10.89.10.2 dev eth0 
10.89.10.0/24 dev eth0 proto kernel scope link src 10.89.10.10 
-- no inbound path: connecting from the client to the carrier NAT's public address (gateway API 18081, ICE 18555)
blocked (no port forwarding)
blocked (private LAN not routable)
-- no real Internet from the lab (masquerade disabled)
client: no Internet access (expected)
gateway: no Internet access (expected)
cloud: no Internet access (expected)
-- cone NAT on both sides
cone-direct                  ok=true pair=host/prflx first_frame_ms=1034 fps=20 loss=0 err=
cone-forced-relay            ok=true pair=relay/prflx first_frame_ms=2071 fps=20 loss=0 err=
-- MITM: cloud rewrites the gateway's signed answer
mitm-sdp                     ok=false pair= first_frame_ms=0 fps=0 loss=0 err=answer rejected: envelope: bad signature
mitm-sig                     ok=false pair= first_frame_ms=0 fps=0 loss=0 err=answer rejected: envelope: bad signature
mitm-attacker-key            ok=false pair= first_frame_ms=0 fps=0 loss=0 err=answer rejected: envelope: bad signature
-- unauthorized device (linked to the account, never paired with the gateway)
unauthorized: "error": "gateway not paired (no pinned key)"
-- symmetric carrier NAT (CGNAT with random port allocation)
gateway cloud reconnect after CGNAT re-map: 21.6 s
symmetric-auto               ok=true pair=host/relay first_frame_ms=5710 fps=20 loss=0 err=
symmetric-forced-relay       ok=true pair=relay/prflx first_frame_ms=2052 fps=19.99 loss=0 err=
gateway reconnect after CGNAT restore: 14.1 s
-- cloud restart
gateway reconnect after cloud restart: 1.4 s (cloud listening again after 0.4 s)
after-cloud-restart          ok=true pair=host/prflx first_frame_ms=1042 fps=20 loss=0 err=
-- Internet outage (carrier uplink cut 20 s)
gateway reconnect after outage: 20.5 s
after-outage                 ok=true pair=host/prflx first_frame_ms=1077 fps=20.01 loss=0 err=
-- revocation: gateway-side revoke of the probe via admin RPC, then live must fail
revoke receipt: "receipt" 
after-revoke                 ok=false pair= first_frame_ms=0 fps=0 loss=0 err=HTTP 403: unauthorized
```
