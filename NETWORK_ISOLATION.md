# Network Isolation Design

> **Design document only.** Nothing in this document was applied during the mission. The camera network
> (192.168.1.0/24), router, switches, DNS and host firewalls were not changed.

## 1. Goals

1. Cameras can reach **only** the Eclipse gateway, plus NTP if needed. They cannot reach the Internet, the vendor cloud or other LAN hosts.
2. Nothing on the LAN except the gateway can open RTSP/ONVIF to cameras.
3. The gateway has **no inbound ports** from the Internet. It only dials out (WSS to the cloud, STUN/TURN, ICE).
4. A compromised camera cannot pivot to office or production systems.
5. Existing users of the cameras (the Tapo app, an existing NVR or Frigate) keep working during migration. This happens in a planned phase, not at once.

## 2. Target topology

```
                      Internet
                         │  (outbound only: 443/tcp cloud, 3478/udp+tcp TURN, UDP for ICE)
                ┌────────┴────────┐
                │  Edge router /  │  no port forwards, no UPnP
                │  firewall       │
                └──┬──────────┬───┘
       VLAN 10 (LAN)          │ VLAN 30 (MGMT, optional)
   office / servers           │
                ┌─────────────┴──────────────┐
                │  Eclipse gateway host       │  NIC A: VLAN 10 (uplink, outbound only)
                │  (dedicated mini-PC or VM)  │  NIC B: VLAN 20 (cameras)
                └─────────────┬──────────────┘
                              │ VLAN 20 "CAMERAS" 192.168.20.0/24 (example)
               ┌──────┬───────┴─┬──────┐
             CAM-01 CAM-02 ... CAM-18     (Tapo C310 / C320WS / C530WS)
```

## 3. Rules (in order of evaluation)

| # | Source | Destination | Port/proto | Action | Purpose |
|---|--------|-------------|-----------|--------|---------|
| 1 | gateway (VLAN 20 IP) | cameras | 554/tcp, 2020/tcp | allow | RTSP + ONVIF (Tapo ONVIF port 2020) |
| 2 | cameras | gateway | established only | allow | replies |
| 3 | cameras | NTP server (gateway or router) | 123/udp | allow | camera clocks (measured skew up to 12.9 s; see compatibility report) |
| 4 | cameras | DHCP/DNS on router | 67/udp, 53/udp | allow (or use static IPs + no DNS) | addressing |
| 5 | cameras | any | any | **deny + log** | blocks vendor cloud, P2P relays and lateral movement |
| 6 | VLAN 10 | VLAN 20 | any | **deny** | no direct camera access from the office LAN |
| 7 | gateway (VLAN 10 IP) | Internet | 443/tcp, 3478/udp+tcp, UDP 1024-65535 | allow | cloud signaling, STUN/TURN, ICE |
| 8 | Internet | gateway | any new connection | **deny** | no inbound ports (works behind CGNAT) |
| 9 | admin workstation (VLAN 30) | gateway | 22/tcp | allow | maintenance; gateway local admin API stays on 127.0.0.1 |

Gateway-host firewall (defence in depth): drop forwarding between NIC A and NIC B (the gateway is **not** a router). The local API listens on 127.0.0.1 only. The ICE UDP port is not reachable from VLAN 20.

## 4. Camera-specific hardening (when migrating)

- Use DHCP reservations or static IPs per camera. On 2026-10-31 an existing camera changed IP after power losses. This is a known reliability issue and also affects the Eclipse config.
- **Vendor cloud:** blocking Internet egress (rule 5) disables the Tapo app's remote view, cloud notifications and firmware checks. Decide per camera before enforcing. Do not modify camera cloud associations from Eclipse.
- Use a dedicated camera account with the least privilege the firmware supports. Tapo exposes one "camera account" for RTSP/ONVIF.
- Disable UPnP on the router so cameras cannot open ports themselves.

## 5. Migration plan (not executed)

1. Inventory current consumers of each camera (Tapo app, existing NVR or Frigate, Eclipse). Tapo cameras allow only a small number of concurrent RTSP sessions (vendor-reported, not measured here).
2. Create VLAN 20 and move **one** low-importance camera. Verify Eclipse live view and existing consumers. Roll back by moving the port back to the old VLAN.
3. Move cameras in batches of 4, monitoring the gateway health page and the existing consumers.
4. Enable rule 5 (deny egress) per camera after the owner accepts losing vendor-cloud features.
5. Enable rule 6 and remove direct LAN access.

Rollback for every step: revert the switch-port VLAN. Router rules are additive and are disabled in reverse order.

## 6. Docker / server notes (observed on this server)

- Docker's internal network `eclipseiso_egress` (192.168.0.0/20, an unrelated existing project) shadows 192.168.1.0/24 inside the Docker VM. Containers therefore cannot reach the cameras, and the Eclipse real-camera gateway runs natively. In a production deployment, give the gateway host **no** Docker networks overlapping the camera VLAN, or run the gateway natively as here.
- The Eclipse compose project uses only 10.88.1-3.0/24 (dev stack) and 10.89.x.0/24 plus 100.64.1.0/24 (CGNAT lab), all `internal: true` except the dev edge network. Published ports bind to 127.0.0.1.
