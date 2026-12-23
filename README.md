# ExitVeil

**English** | [简体中文](README.zh-CN.md)

> A veil over your proxy exit: WebRTC probes see no real IP,
> and DNS resolves where your traffic exits.

ExitVeil blocks the two classic leak channels **on the VPS side** of a
proxy setup, for sing-box, Xray, and WireGuard servers:

- **WebRTC** — rejects STUN protocol and STUN ports, so leak-test sites
  get no public-IP candidate from the browser.
- **DNS** — hijacks plaintext DNS (port 53) into the core's resolver and
  sends upstream lookups as DoH **through the exit outbound**, so the
  resolver location matches the traffic exit instead of exposing the
  VPS datacenter or your ISP.

Most leak protection lives on the client. ExitVeil is the missing
server-side half: one command, idempotent, with backup and rollback.

## Prerequisite (read this first)

The client's **UDP traffic must pass through this VPS** (client TUN /
VPN mode). If only TCP is proxied, STUN and DNS packets never reach the
VPS and nothing server-side can stop the leak — fix the client first.
Client templates are in [`client-templates/`](client-templates/)
(FlClash/mihomo and sing-box). Also disable your browser's Secure DNS
or set it to system DNS.

Blocking is not spoofing: WebRTC tests will show "no public IP", and
the DNS resolver will appear as Cloudflare/Google in the exit's
country. Local host candidates (LAN IP / `.local` mDNS) are generated
in the browser and cannot be controlled from the server.

## Usage

```bash
sudo python3 exitveil.py status            # read-only: what's detected / active
sudo python3 exitveil.py apply --dry-run   # preview the changes
sudo python3 exitveil.py apply --restart   # apply WebRTC + DNS, restart core
sudo python3 exitveil.py remove --restart  # remove only what ExitVeil added
```

Options:

| Flag | Effect |
|---|---|
| `--webrtc-only` / `--dns-only` | Apply only one of the two protections |
| `--dns-exit <tag>` | Outbound DNS lookups exit through. **Set this for chained exits** (e.g. residential), otherwise resolution happens at the VPS and its location won't match the exit |
| `--dns-server <IP>` | DoH resolver, default `1.1.1.1` |
| `--force-dns` | Replace an existing `dns` section (default: preserve it, only add hijack rules) |
| `--mode` / `--config` | Force stack type / config path (default: auto-detect) |

## How it works per stack

| Mode | WebRTC | DNS |
|---|---|---|
| sing-box | sniff + reject STUN protocol and ports 3478/5349/19302-19309 | `hijack-dns` + dns module, DoH detoured via exit, `ipv4_only`, no local fallback |
| Xray | STUN-port UDP → blackhole | dns outbound hijacks port 53; DoH queries tagged and routed via exit, `UseIPv4` |
| WireGuard (`nft-forward`) | nftables FORWARD drop of STUN ports | FORWARD drop of plaintext DNS (fail-closed; clients must use DoH/FakeIP), persisted via systemd |
| `nft-output` | Same drops on OUTPUT | Same; note this also blocks the VPS's own WebRTC/plain DNS |

## Safety

- Configs are backed up to `/var/lib/exitveil/` before every edit
- Edited configs are validated with the core's own checker
  (`sing-box check` / `xray run -test`); on failure the backup is restored
- Idempotent: re-running `apply` changes nothing; `remove` restores the
  config exactly, including only removing sniff/hijack rules and the
  dns section if ExitVeil added them
- Nothing restarts unless you pass `--restart`
- Configs with `//` comments (not plain JSON) are refused, never guess-edited

## Performance

No daemon, no extra hop: a few route/firewall rules matched once per
connection. The only visible cost is the first DNS lookup per domain
(DoH via the exit, then cached) and WebRTC calls falling back to
TURN/TCP or failing if they are pure P2P.

## Verify

With the client TUN on and traffic via this VPS:

- https://browserleaks.com/webrtc → Public IP should be empty
- https://dnsleaktest.com (Extended) → only resolvers in the exit's
  country, never your ISP. Showing the VPS's country means
  `--dns-exit` points at the wrong outbound
- Real IP / ISP resolver shown → UDP/DNS bypasses the VPS; fix the client

## Requirements

Python 3 (bundled with Ubuntu/Debian); nftables package for nft modes.
No third-party libraries.

## License

MIT
