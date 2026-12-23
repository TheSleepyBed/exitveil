# ExitVeil（守口）

[English](README.md) | **简体中文**

> 给代理出口蒙一层纱：WebRTC 探测看不到真实 IP，DNS 解析位置与出口一致。

在 VPS 上同时堵两条泄漏通道：

- **WebRTC**：阻断 STUN 探测，检测网站拿不到公网候选 IP
- **DNS**：劫持明文 DNS（53 端口），上游解析改走 DoH 并从代理出口发出，
  解析器位置与流量出口一致，不再暴露 VPS 机房/运营商位置

## 前提（最重要）

客户端的 **UDP 流量必须经过这台 VPS**（客户端开 TUN / VPN 全局模式）。
只有 TCP 走代理时，STUN 和 DNS 包根本不进 VPS，本工具拦不到。
客户端侧配置见 `client-templates/`（FlClash/mihomo 与 sing-box 两份），
浏览器另需关 Secure DNS 或设为系统 DNS。

阻断 ≠ 伪装：WebRTC 检测结果会变成「无公网 IP」；DNS 解析器会显示为
出口所在国的 Cloudflare/Google。浏览器本地的内网 IP / `.local` 候选
VPS 管不了。

## 用法

```bash
sudo python3 exitveil.py status            # 只读看现状
sudo python3 exitveil.py apply --dry-run   # 预览修改
sudo python3 exitveil.py apply --restart   # 应用 WebRTC+DNS 并重启核心
sudo python3 exitveil.py remove --restart  # 撤销（只删自己加的）
```

可选参数：

| 参数 | 作用 |
|---|---|
| `--webrtc-only` / `--dns-only` | 只做其中一项 |
| `--dns-exit <tag>` | DNS 解析从哪个 outbound 出去。**链式出口（家宽等）务必指定**，否则默认走 route final/第一个代理 outbound，可能就是 VPS 本机，解析位置和家宽出口对不上 |
| `--dns-server <IP>` | DoH 解析器，默认 1.1.1.1 |
| `--force-dns` | 已有 dns 配置段时也替换成我们的（默认保留并提醒） |
| `--mode` / `--config` | 手动指定栈类型 / 配置路径（默认自动识别） |

## 各栈做法

| 模式 | WebRTC | DNS |
|---|---|---|
| sing-box | sniff + 拒绝 stun 协议与端口 3478/5349/19302-19309 | `hijack-dns` 劫持 + dns 模块 DoH detour 出口，ipv4_only，无本地兜底 |
| Xray | STUN 端口 UDP → blackhole | dns outbound 劫持 53 端口 + dns 模块 DoH，查询经出口路由，UseIPv4 |
| WireGuard (nft-forward) | nftables FORWARD 丢 STUN 端口 | FORWARD 丢明文 DNS（fail-closed，客户端必须用 DoH/FakeIP）；systemd 持久化 |
| nft-output | 同上，OUTPUT 链 | 同上；注意也会拦 VPS 自己发起的 WebRTC/明文 DNS |

已有 dns 配置段默认保留（只加劫持规则并提醒核对），`--force-dns` 才替换。

## 安全设计

- 改配置前自动备份到 `/var/lib/exitveil/`（带时间戳）
- 改完用核心自己的校验器验证（`sing-box check` / `xray run -test`），
  校验失败自动恢复备份
- 幂等：重复 apply 不重复加；remove 精确恢复（包括只删自己加的
  sniff/hijack 规则和 dns 段，用户原有的不动）
- 默认不重启服务，加 `--restart` 才重启
- 配置带 `//` 注释（非纯 JSON）时拒绝编辑

## 验证

客户端开 TUN 连上 VPS 后：

- https://browserleaks.com/webrtc → Public IP 为空
- https://dnsleaktest.com 跑 Extended Test → 只有出口所在国的解析器，
  没有你的运营商；显示 VPS 所在国说明 `--dns-exit` 没指对
- 显示真实 IP / 运营商解析器 → UDP/DNS 没进 VPS，先修客户端 TUN

## 依赖

Python 3（Ubuntu/Debian 自带），nft 模式需要 nftables 包。无第三方库。

## 许可证

MIT
