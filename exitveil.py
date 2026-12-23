#!/usr/bin/env python3
"""ExitVeil （守口）: block WebRTC/STUN + DNS leaks on a VPS proxy server.

WebRTC: rejects STUN protocol + STUN ports so detection sites get no
public-IP candidate. DNS: hijacks plain DNS (port 53) into the core's
resolver and sends upstream lookups as DoH through the exit outbound, so
the resolver location matches the traffic exit instead of the VPS/ISP.

Per stack:
  - sing-box : route rules sniff / hijack-dns / reject stun + dns module
               with DoH server detoured via the exit outbound
  - Xray     : dns module (DoH, tagged, routed via exit) + dns outbound
               hijacking port 53 + STUN ports to blackhole
  - WireGuard: nftables FORWARD drop for STUN ports and plain DNS
               (clients must use DoH/FakeIP; fail-closed), persisted
               via a systemd unit when systemd is present
  - nft-output: same drops on OUTPUT (opt-in; also blocks the VPS's own
               WebRTC/STUN and plain DNS)

Important: this only works if the client's UDP traffic actually passes
through this VPS (client TUN / VPN mode). If only TCP is proxied, STUN
and DNS packets never reach the VPS and nothing here can stop the leak;
fix the client (TUN mode, browser disable_non_proxied_udp, hijack DNS)
instead. Client templates are in client-templates/.

Safety: every config edit is backed up first, validated with the core's
own checker when available, idempotent, and removable with `remove`.
Existing dns sections are preserved unless --force-dns is given.
Nothing is restarted unless you pass --restart.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time

VERSION = "1.1.0"
STUN_PORTS = [3478, 5349] + list(range(19302, 19310))  # STUN/TURN + Google STUN
TAG = "exitveil"
DNS_TAG = "exitveil-dns"          # xray dns.tag / sing-box dns server tag
DNS_OUT_TAG = "exitveil-dns-out"  # dns hijack outbound (xray / old sing-box)
LEGACY_TAGS = ("webrtc-block", "webrtc-block-dns-out")
LEGACY_DNS_TAG = "webrtc-block-dns"
STATE_DIR = os.environ.get(
    "EXITVEIL_STATE_DIR",
    os.environ.get("WEBRTC_BLOCK_STATE_DIR", "/var/lib/exitveil"))
NFT_TABLE = "exitveil"
NFT_FILE = "/etc/nftables.d/exitveil.nft"
UNIT_FILE = "/etc/systemd/system/exitveil.service"

SINGBOX_CONFIGS = [
    "/etc/sing-box/config.json",
    "/usr/local/etc/sing-box/config.json",
    "/etc/singbox/config.json",
]
XRAY_CONFIGS = [
    "/usr/local/etc/xray/config.json",
    "/etc/xray/config.json",
    "/usr/local/etc/v2ray/config.json",
]


def log(msg):
    print(f"[exitveil] {msg}")


def die(msg):
    print(f"[exitveil] ERROR: {msg}", file=sys.stderr)
    sys.exit(1)


def run(cmd, check=False):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if check and r.returncode != 0:
        die(f"command failed: {' '.join(cmd)}\n{r.stdout}{r.stderr}")
    return r


def need_root(dry):
    if not dry and os.geteuid() != 0:
        die("need root (sudo). Re-run with sudo, or use --dry-run to preview.")


def backup(path):
    os.makedirs(STATE_DIR, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S") + f"-{int(time.time() * 1000) % 1000:03d}"
    dst = os.path.join(STATE_DIR, f"{os.path.basename(path)}.bak-{stamp}")
    shutil.copy2(path, dst)
    log(f"backup: {path} -> {dst}")
    return dst


def load_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        die(f"config file not found: {path}")
    except json.JSONDecodeError as e:
        die(f"{path} is not plain JSON ({e}). If it contains // comments, "
            "remove them first; refusing to guess-edit it.")


def save_json(path, data):
    tmp = path + ".exitveil.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, path)


def state_read():
    p = os.path.join(STATE_DIR, "state.json")
    if os.path.isfile(p):
        try:
            with open(p, encoding="utf-8") as f:
                return json.load(f)
        except (json.JSONDecodeError, OSError):
            pass
    return {}


def state_write(key, value):
    os.makedirs(STATE_DIR, exist_ok=True)
    st = state_read()
    if value is None:
        st.pop(key, None)
    else:
        st[key] = value
    with open(os.path.join(STATE_DIR, "state.json"), "w", encoding="utf-8") as f:
        json.dump(st, f, indent=2)


def state_entry(key):
    return dict(state_read().get(key, {}))


# ---------------------------------------------------------------- detection

def service_config_path(service):
    """Best-effort: pull -c <path> out of the systemd unit's ExecStart."""
    if not shutil.which("systemctl"):
        return None
    r = run(["systemctl", "cat", service])
    if r.returncode != 0:
        return None
    m = re.search(r"(?:-c|--config)\s+(\S+\.json)", r.stdout)
    return m.group(1) if m else None


def find_config(candidates, service):
    p = service_config_path(service)
    if p and os.path.isfile(p):
        return p
    for c in candidates:
        if os.path.isfile(c):
            return c
    return None


def detect():
    found = {}
    sb = find_config(SINGBOX_CONFIGS, "sing-box")
    if sb or shutil.which("sing-box"):
        found["sing-box"] = sb
    xr = find_config(XRAY_CONFIGS, "xray")
    if xr or shutil.which("xray"):
        found["xray"] = xr
    if os.path.isdir("/etc/wireguard") and os.listdir("/etc/wireguard"):
        found["wireguard"] = "/etc/wireguard"
    return found


def singbox_version():
    exe = shutil.which("sing-box")
    if not exe:
        return None
    r = run([exe, "version"])
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", r.stdout + r.stderr)
    return tuple(int(x) for x in m.groups()) if m else None


def pick_exit(cfg, requested, kind):
    """Choose the outbound DNS lookups should exit through."""
    outbounds = [o for o in cfg.get("outbounds", []) if isinstance(o, dict)]
    tags = [o.get("tag") for o in outbounds if o.get("tag")]
    if requested:
        if tags and requested not in tags:
            die(f"--dns-exit {requested} not found in outbounds {tags}")
        return requested
    if kind == "sing-box":
        final = cfg.get("route", {}).get("final")
        if final:
            if final in ("direct", "freedom"):
                log(f"WARNING: DNS will exit via '{final}' (this VPS itself). "
                    "If you chain to a residential/other exit, re-run with "
                    "--dns-exit <that outbound tag> so resolver location "
                    "matches the traffic exit.")
            return final
    skip = {"direct", "block", "dns", "blackhole", "freedom"}
    for o in outbounds:
        if o.get("type") not in skip and o.get("protocol") not in skip and o.get("tag"):
            return o["tag"]
    for o in outbounds:
        if o.get("tag"):
            log(f"WARNING: DNS will exit via '{o['tag']}' (this VPS itself). "
                "If you chain to a residential/other exit, re-run with "
                "--dns-exit <that outbound tag> so resolver location matches.")
            return o["tag"]
    return "direct"


# ---------------------------------------------------------------- sing-box

def is_our_singbox_rule(rule):
    if not isinstance(rule, dict):
        return False
    if rule.get("protocol") == "stun" and rule.get("action") == "reject":
        return True
    if rule.get("outbound") in (TAG, DNS_OUT_TAG) + LEGACY_TAGS:
        return True
    return (rule.get("network") == "udp" and rule.get("action") == "reject"
            and set(rule.get("port") or []) == set(STUN_PORTS))


def singbox_apply(path, dry, opts):
    cfg = load_json(path)
    ver = singbox_version()
    modern = ver is None or ver >= (1, 11, 0)
    new_dns_format = ver is None or ver >= (1, 12, 0)
    route = cfg.setdefault("route", {})
    rules = route.setdefault("rules", [])
    key = "sing-box:" + os.path.abspath(path)
    st = state_entry(key)
    insert_at = 1 if rules and rules[0].get("action") == "sniff" else 0
    new_rules = []
    dns_changed = False

    if insert_at == 0 and modern:
        new_rules.append({"action": "sniff"})
        st["added_sniff"] = True

    if opts["dns"]:
        hijack_present = any(
            isinstance(r, dict) and (r.get("action") == "hijack-dns"
                                     or r.get("outbound") == DNS_OUT_TAG)
            for r in rules)
        if not hijack_present:
            if modern:
                new_rules.append({"protocol": "dns", "action": "hijack-dns"})
            else:
                outbounds = cfg.setdefault("outbounds", [])
                if not any(o.get("tag") == DNS_OUT_TAG for o in outbounds
                           if isinstance(o, dict)):
                    outbounds.append({"type": "dns", "tag": DNS_OUT_TAG})
                new_rules.append({"protocol": "dns", "outbound": DNS_OUT_TAG})
            st["added_hijack"] = True
        # dns module: add ours only if absent (or forced)
        existing_dns = cfg.get("dns")
        ours = bool(existing_dns) and any(
            isinstance(s, dict) and s.get("tag") == DNS_TAG
            for s in existing_dns.get("servers", []))
        if existing_dns and not opts["force_dns"]:
            if not ours:
                log("sing-box: existing dns section preserved; verify its "
                    "servers use DoH with detour via your exit, or re-run "
                    "with --force-dns.")
        else:
            exit_tag = pick_exit(cfg, opts["dns_exit"], "sing-box")
            if new_dns_format:
                server = {"type": "https", "tag": DNS_TAG,
                          "server": opts["dns_server"], "detour": exit_tag}
            else:
                server = {"tag": DNS_TAG,
                          "address": f"https://{opts['dns_server']}/dns-query",
                          "detour": exit_tag}
            cfg["dns"] = {"servers": [server], "final": DNS_TAG,
                          "strategy": "ipv4_only"}
            st["added_dns_section"] = True
            dns_changed = True
            log(f"sing-box: dns module -> DoH {opts['dns_server']} via "
                f"outbound '{exit_tag}', ipv4_only, no local fallback")

    if opts["webrtc"] and not any(is_our_singbox_rule(r) for r in rules):
        if modern:
            new_rules.append({"protocol": "stun", "action": "reject"})
            new_rules.append({"network": "udp", "port": STUN_PORTS,
                              "action": "reject"})
        else:
            outbounds = cfg.setdefault("outbounds", [])
            if not any(o.get("tag") == TAG for o in outbounds
                       if isinstance(o, dict)):
                outbounds.append({"type": "block", "tag": TAG})
            new_rules.append({"network": "udp", "port": STUN_PORTS,
                              "outbound": TAG})

    # A lone sniff rule with nothing after it is not a change worth making.
    if new_rules == [{"action": "sniff"}] and not dns_changed:
        log("sing-box: protections already present, nothing to do.")
        return False
    if not new_rules and not dns_changed:
        log("sing-box: protections already present, nothing to do.")
        return False

    route["rules"] = rules[:insert_at] + new_rules + rules[insert_at:]
    log(f"sing-box {'.'.join(map(str, ver)) if ver else '(version unknown)'}: "
        f"insert {len(new_rules)} rule(s) into route.rules in {path}")
    if dry:
        print(json.dumps(new_rules, indent=2))
        if "dns" in cfg:
            print(json.dumps({"dns": cfg["dns"]}, indent=2))
        return False
    bak = backup(path)
    save_json(path, cfg)
    exe = shutil.which("sing-box")
    if exe:
        r = run([exe, "check", "-c", path])
        if r.returncode != 0:
            shutil.copy2(bak, path)
            die(f"sing-box check failed, config restored from backup.\n{r.stdout}{r.stderr}")
        log("sing-box check: OK")
    state_write(key, st)
    return True


def singbox_remove(path, dry):
    cfg = load_json(path)
    key = "sing-box:" + os.path.abspath(path)
    st = state_entry(key)
    rules = cfg.get("route", {}).get("rules", [])
    kept = [r for r in rules if not is_our_singbox_rule(r)]
    if st.get("added_hijack"):
        kept = [r for r in kept
                if not (isinstance(r, dict) and r.get("action") == "hijack-dns")]
    if st.get("added_sniff") and kept and kept[0].get("action") == "sniff":
        kept = kept[1:]
    removed = len(rules) - len(kept)
    outbounds = cfg.get("outbounds", [])
    kept_ob = [o for o in outbounds
               if not (isinstance(o, dict) and o.get("tag") in (TAG, DNS_OUT_TAG) + LEGACY_TAGS
                       and o.get("type") in ("block", "dns"))]
    drop_dns = bool(st.get("added_dns_section") and "dns" in cfg)
    if removed == 0 and len(kept_ob) == len(outbounds) and not drop_dns:
        log("sing-box: no ExitVeil rules found, nothing to remove.")
        return False
    log(f"sing-box: remove {removed} rule(s)"
        + (" and our dns section" if drop_dns else "") + f" from {path}")
    if dry:
        return False
    backup(path)
    if kept:
        cfg["route"]["rules"] = kept
    else:
        cfg["route"].pop("rules", None)
        if not cfg["route"]:
            del cfg["route"]
    if "outbounds" in cfg:
        cfg["outbounds"] = kept_ob
    if drop_dns:
        del cfg["dns"]
    save_json(path, cfg)
    state_write(key, None)
    return True


# ---------------------------------------------------------------- Xray

def is_our_xray_rule(rule):
    if not isinstance(rule, dict):
        return False
    if rule.get("outboundTag") in (TAG, DNS_OUT_TAG) + LEGACY_TAGS:
        return True
    tags = rule.get("inboundTag") or []
    return DNS_TAG in tags or LEGACY_DNS_TAG in tags


def xray_apply(path, dry, opts):
    cfg = load_json(path)
    routing = cfg.setdefault("routing", {})
    rules = routing.setdefault("rules", [])
    key = "xray:" + os.path.abspath(path)
    st = state_entry(key)
    outbounds = cfg.setdefault("outbounds", [])
    new_rules = []
    dns_changed = False

    if opts["dns"]:
        if not any(isinstance(o, dict) and o.get("tag") == DNS_OUT_TAG
                   for o in outbounds):
            outbounds.append({"tag": DNS_OUT_TAG, "protocol": "dns"})
            st["added_dns_outbound"] = True
        if not any(is_our_xray_rule(r) and r.get("outboundTag") == DNS_OUT_TAG
                   for r in rules):
            new_rules.append({"type": "field", "port": "53",
                              "network": "tcp,udp",
                              "outboundTag": DNS_OUT_TAG})
            st["added_hijack"] = True
        existing_dns = cfg.get("dns")
        if existing_dns and not opts["force_dns"]:
            if existing_dns.get("tag") != DNS_TAG:
                log("xray: existing dns section preserved; verify it uses "
                    "DoH and its queries route via your exit, or use "
                    "--force-dns.")
        else:
            exit_tag = pick_exit(cfg, opts["dns_exit"], "xray")
            cfg["dns"] = {
                "servers": [f"https://{opts['dns_server']}/dns-query"],
                "queryStrategy": "UseIPv4",
                "tag": DNS_TAG,
            }
            st["added_dns_section"] = True
            dns_changed = True
            if not any(is_our_xray_rule(r) and DNS_TAG in (r.get("inboundTag") or [])
                       for r in rules):
                new_rules.append({"type": "field", "inboundTag": [DNS_TAG],
                                  "outboundTag": exit_tag})
            log(f"xray: dns module -> DoH {opts['dns_server']}, queries routed "
                f"via outbound '{exit_tag}', UseIPv4")

    if opts["webrtc"] and not any(
            isinstance(r, dict) and r.get("outboundTag") == TAG for r in rules):
        if not any(isinstance(o, dict) and o.get("tag") == TAG for o in outbounds):
            outbounds.append({"tag": TAG, "protocol": "blackhole"})
        port_str = ",".join(str(p) for p in STUN_PORTS)
        new_rules.append({"type": "field", "network": "udp", "port": port_str,
                          "outboundTag": TAG})
        log("note: Xray cannot sniff STUN on non-standard ports; standard/"
            "Google STUN ports are covered, which detection scripts use.")

    if not new_rules and not dns_changed:
        log("xray: protections already present, nothing to do.")
        return False
    routing["rules"] = new_rules + rules
    log(f"xray: prepend {len(new_rules)} rule(s) to routing.rules in {path}")
    if dry:
        print(json.dumps(new_rules, indent=2))
        if "dns" in cfg:
            print(json.dumps({"dns": cfg["dns"]}, indent=2))
        return False
    bak = backup(path)
    save_json(path, cfg)
    exe = shutil.which("xray")
    if exe:
        r = run([exe, "run", "-test", "-config", path])
        if r.returncode != 0:
            shutil.copy2(bak, path)
            die(f"xray config test failed, config restored from backup.\n{r.stdout}{r.stderr}")
        log("xray config test: OK")
    state_write(key, st)
    return True


def xray_remove(path, dry):
    cfg = load_json(path)
    key = "xray:" + os.path.abspath(path)
    st = state_entry(key)
    rules = cfg.get("routing", {}).get("rules", [])
    kept = [r for r in rules if not is_our_xray_rule(r)]
    outbounds = cfg.get("outbounds", [])
    kept_ob = [o for o in outbounds
               if not (isinstance(o, dict)
                       and ((o.get("tag") in (TAG, "webrtc-block")
                             and o.get("protocol") == "blackhole")
                            or (o.get("tag") in (DNS_OUT_TAG, "webrtc-block-dns-out")
                                and o.get("protocol") == "dns")))]
    drop_dns = bool(st.get("added_dns_section") and "dns" in cfg)
    if len(kept) == len(rules) and len(kept_ob) == len(outbounds) and not drop_dns:
        log("xray: no ExitVeil rules found, nothing to remove.")
        return False
    log(f"xray: remove {len(rules) - len(kept)} rule(s)"
        + (" and our dns section" if drop_dns else "") + f" from {path}")
    if dry:
        return False
    backup(path)
    if kept:
        cfg["routing"]["rules"] = kept
    else:
        cfg["routing"].pop("rules", None)
        if not cfg["routing"]:
            del cfg["routing"]
    if "outbounds" in cfg:
        cfg["outbounds"] = kept_ob
    if drop_dns:
        del cfg["dns"]
    save_json(path, cfg)
    state_write(key, None)
    return True


# ---------------------------------------------------------------- nftables

def nft_ruleset(chain, opts):
    ports = ", ".join(str(p) for p in STUN_PORTS)
    lines = []
    if opts["webrtc"]:
        lines.append(f'        udp dport {{ {ports} }} counter drop '
                     f'comment "exitveil"')
    if opts["dns"]:
        lines.append('        udp dport 53 counter drop comment "dns-block"')
        lines.append('        tcp dport 53 counter drop comment "dns-block"')
    body = "\n".join(lines)
    return f"""table inet {NFT_TABLE} {{
    chain {chain} {{
        type filter hook {chain} priority -10; policy accept;
{body}
    }}
}}
"""


def nft_apply(chain, dry, opts):
    if not shutil.which("nft"):
        die("nft not found. Install nftables (apt install nftables), "
            "or use the sing-box/xray mode instead.")
    ruleset = nft_ruleset(chain, opts)
    log(f"nftables: drop rules on {chain} chain (IPv4+IPv6):")
    print(ruleset)
    if opts["dns"]:
        log("note: plain DNS is blocked fail-closed; clients must resolve "
            "via DoH/FakeIP inside the tunnel (see client-templates/). "
            "Use --webrtc-only if clients rely on forwarded plain DNS.")
    if dry:
        return False
    os.makedirs(os.path.dirname(NFT_FILE), exist_ok=True)
    with open(NFT_FILE, "w", encoding="utf-8") as f:
        f.write(ruleset)
    run(["nft", "delete", "table", "inet", NFT_TABLE])  # ignore failure
    run(["nft", "-f", NFT_FILE], check=True)
    if shutil.which("systemctl") and os.path.isdir("/run/systemd/system"):
        with open(UNIT_FILE, "w", encoding="utf-8") as f:
            f.write(f"""[Unit]
Description=WebRTC/STUN + DNS leak block (nftables)
After=network-pre.target
Before=network.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f {NFT_FILE}
ExecStop=/usr/sbin/nft delete table inet {NFT_TABLE}

[Install]
WantedBy=multi-user.target
""")
        run(["systemctl", "daemon-reload"])
        run(["systemctl", "enable", "--now", "exitveil.service"])
        log("persisted via systemd unit exitveil.service (survives reboot)")
    else:
        log("WARNING: no systemd; rules are live now but will not survive reboot.")
    return True


def nft_remove(dry):
    log("nftables: delete table inet " + NFT_TABLE + " and its systemd unit")
    if dry:
        return False
    if shutil.which("systemctl"):
        run(["systemctl", "disable", "--now", "exitveil.service"])
        run(["systemctl", "disable", "--now", "webrtc-block.service"])
    if shutil.which("nft"):
        run(["nft", "delete", "table", "inet", NFT_TABLE])
        run(["nft", "delete", "table", "inet", "webrtc_block"])
    for p in (UNIT_FILE, NFT_FILE,
              "/etc/systemd/system/webrtc-block.service",
              "/etc/nftables.d/webrtc-block.nft"):
        if os.path.exists(p):
            os.remove(p)
    if shutil.which("systemctl"):
        run(["systemctl", "daemon-reload"])
    return True


def nft_active():
    if not shutil.which("nft"):
        return False
    return run(["nft", "list", "table", "inet", NFT_TABLE]).returncode == 0


# ---------------------------------------------------------------- commands

def restart(service):
    if not shutil.which("systemctl"):
        log(f"no systemd; restart {service} yourself to apply.")
        return
    log(f"restarting {service} ...")
    r = run(["systemctl", "restart", service])
    time.sleep(1)
    active = run(["systemctl", "is-active", service]).stdout.strip()
    if r.returncode != 0 or active != "active":
        die(f"{service} did not come back (state={active}). "
            f"Check: journalctl -u {service} -n 50 ; backups are in {STATE_DIR}")
    log(f"{service} is active.")


def pick_mode(args):
    if args.mode != "auto":
        return args.mode
    found = detect()
    for mode in ("sing-box", "xray"):
        if mode in found:
            return mode
    if "wireguard" in found:
        return "nft-forward"
    die("no sing-box / xray / wireguard detected. "
        "Pass --mode sing-box|xray|nft-forward|nft-output explicitly "
        "(and --config PATH if the config is in a non-standard place).")


def make_opts(args):
    return {
        "webrtc": not args.dns_only,
        "dns": not args.webrtc_only,
        "dns_exit": args.dns_exit,
        "dns_server": args.dns_server,
        "force_dns": args.force_dns,
    }


def cmd_status(args):
    found = detect()
    print(f"ExitVeil {VERSION}")
    print(f"detected: {found or 'nothing'}")
    for mode, path in found.items():
        if mode == "sing-box" and path:
            cfg = load_json(path)
            rules = cfg.get("route", {}).get("rules", [])
            webrtc = any(is_our_singbox_rule(r) for r in rules)
            dns = any(isinstance(r, dict) and r.get("action") == "hijack-dns"
                      for r in rules)
            print(f"sing-box {path}: WebRTC {'BLOCKED' if webrtc else 'not blocked'}"
                  f" | DNS hijack {'ON' if dns else 'off'}"
                  f" | dns section {'present' if 'dns' in cfg else 'absent'}")
        if mode == "xray" and path:
            cfg = load_json(path)
            rules = cfg.get("routing", {}).get("rules", [])
            webrtc = any(isinstance(r, dict) and r.get("outboundTag") == TAG
                         for r in rules)
            dns = any(isinstance(r, dict) and r.get("outboundTag") == DNS_OUT_TAG
                      for r in rules)
            print(f"xray {path}: WebRTC {'BLOCKED' if webrtc else 'not blocked'}"
                  f" | DNS hijack {'ON' if dns else 'off'}"
                  f" | dns section {'present' if 'dns' in cfg else 'absent'}")
    print(f"nftables table inet {NFT_TABLE}: {'active' if nft_active() else 'not active'}")
    print("\nVerify from the client (TUN/VPN on, traffic via this VPS):")
    print("  https://browserleaks.com/webrtc  -> Public IP should be empty")
    print("  https://dnsleaktest.com (Extended) -> only resolvers in the exit's")
    print("      country, never your ISP; ideally a single resolver family")
    print("  shows real IP / ISP resolver -> UDP/DNS bypasses VPS; fix client first")


def cmd_apply(args):
    need_root(args.dry_run)
    mode = pick_mode(args)
    opts = make_opts(args)
    changed, service = False, None
    if mode == "sing-box":
        path = args.config or find_config(SINGBOX_CONFIGS, "sing-box")
        if not path:
            die("sing-box config not found; pass --config PATH")
        changed, service = singbox_apply(path, args.dry_run, opts), "sing-box"
    elif mode == "xray":
        path = args.config or find_config(XRAY_CONFIGS, "xray")
        if not path:
            die("xray config not found; pass --config PATH")
        changed, service = xray_apply(path, args.dry_run, opts), "xray"
    elif mode in ("nft-forward", "nft-output"):
        changed = nft_apply(mode.split("-")[1], args.dry_run, opts)
    if args.dry_run:
        log("dry-run only, nothing changed.")
    elif changed and service:
        if args.restart:
            restart(service)
        else:
            log(f"config updated but NOT restarted. Apply with: "
                f"systemctl restart {service}   (or re-run with --restart)")
    elif changed:
        log("done. Verify WebRTC + DNS from the client (TUN on).")


def cmd_remove(args):
    need_root(args.dry_run)
    mode = pick_mode(args)
    changed, service = False, None
    if mode == "sing-box":
        path = args.config or find_config(SINGBOX_CONFIGS, "sing-box")
        if not path:
            die("sing-box config not found; pass --config PATH")
        changed, service = singbox_remove(path, args.dry_run), "sing-box"
    elif mode == "xray":
        path = args.config or find_config(XRAY_CONFIGS, "xray")
        if not path:
            die("xray config not found; pass --config PATH")
        changed, service = xray_remove(path, args.dry_run), "xray"
    elif mode in ("nft-forward", "nft-output"):
        changed = nft_remove(args.dry_run)
    if changed and service and not args.dry_run:
        if args.restart:
            restart(service)
        else:
            log(f"removed from config; restart to take effect: systemctl restart {service}")


def main():
    p = argparse.ArgumentParser(
        description="Block WebRTC/STUN + DNS leaks on a VPS proxy server")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("status", "apply", "remove"):
        s = sub.add_parser(name)
        s.add_argument("--mode", default="auto",
                       choices=["auto", "sing-box", "xray", "nft-forward", "nft-output"])
        s.add_argument("--config", help="explicit config path (sing-box/xray)")
        s.add_argument("--restart", action="store_true",
                       help="restart the core service after editing its config")
        s.add_argument("--dry-run", action="store_true", help="preview only")
        s.add_argument("--webrtc-only", action="store_true",
                       help="only WebRTC/STUN blocking, no DNS changes")
        s.add_argument("--dns-only", action="store_true",
                       help="only DNS leak protection, no WebRTC changes")
        s.add_argument("--dns-exit", metavar="TAG",
                       help="outbound tag DNS lookups should exit through "
                            "(default: route final / first proxy outbound)")
        s.add_argument("--dns-server", default="1.1.1.1", metavar="IP",
                       help="DoH resolver IP (default 1.1.1.1)")
        s.add_argument("--force-dns", action="store_true",
                       help="replace an existing dns section with ours")
    args = p.parse_args()
    {"status": cmd_status, "apply": cmd_apply, "remove": cmd_remove}[args.cmd](args)


if __name__ == "__main__":
    main()
