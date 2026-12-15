# SingGate

**SingGate** (`luci-app-singgate`) is a minimal, lightweight LuCI app for [sing-box](https://github.com/SagerNet/sing-box) on OpenWrt (`firewall4` / `nftables`).

Instead of bloated multi-node `selector`/`urltest` policy generators, SingGate combines **single-node management, centralized proxy/inbound settings, skeleton JSON/JSONC editing (DNS, routing, rule sets), and high-performance nftables transparent proxying**, offering a clean, predictable router proxy experience.

> [!NOTE]
> The LuCI interface design and layout take inspiration from [HomeProxy](https://github.com/immortalwrt/homeproxy) (HP). Special thanks to the HomeProxy project.

---

## Highlights & Features

- **Single-Node Management & Local Share-Link Import (`Node management`)**
  - Manage proxy nodes cleanly on a dedicated page and pick the active node on **Proxy settings** (`active_node` also acts as the service master switch; selecting `Disabled` stops SingGate).
  - Supports **Hysteria2** (with Salamander obfuscation), **VLESS** (TCP / WebSocket / gRPC / HTTPUpgrade, TLS / Reality / uTLS, Flow), **Trojan**, **Shadowsocks** (including 2022 ciphers), **TUIC**, **AnyTLS**, **SOCKS** (5 / 4a / 4), **HTTP**, and **Raw Outbound / Endpoint JSON** (e.g. WireGuard or Tailscale endpoints, with `tag` overridden to `"main-out"` at runtime).
  - Built-in client-side share-link importer supporting batch line-by-line parsing for `vless://`, `hy2://`, `hysteria2://`, `trojan://`, `ss://`, `tuic://`, `anytls://`, `socks://`, and `socks5://`.

- **Skeleton JSON/JSONC & Non-Intrusive Runtime Assembly (`Configuration editor`)**
  - Keeps `/etc/singgate/config.json` (including comments) strictly for your DNS, routing, `rule_set`, and `http_clients` skeleton (`dns-in` + `direct-out`), rejecting proxy outbounds/endpoints, `tproxy`/`tun` inbounds, `clash_api`/`api` services, `route.default_mark`, `experimental.cache_file`, and top-level `"log"` inside the skeleton JSON, and validating with `sing-box check` (`--skeleton`) before saving.
  - At runtime, `config-helper.uc` compiles the selected node as `main-out` and dynamically injects `tproxy-in` or `tun-in` (`singgate0`, `auto_route: false`, `auto_redirect: false`), `log` (`level`, `timestamp: true`, `output`), `route.default_mark`, `experimental.cache_file`, custom domain rules, and the `api` service into `/var/run/singgate/singgate.json`.

- **Dedicated nftables Transparent Proxy & One-Click TProxy / TUN Switching**
  - Switch between **TProxy** (default, TCP + UDP on configurable port `7894`) and **TUN** (`singgate0`, configurable MTU `9000`) directly in **Proxy settings**.
  - Manages its own `table inet singgate` firewall rules and policy routing without relying on sing-box's `auto_route` / `auto_redirect` (no `kmod-nft-queue` required).
  - **Official sing-box Mainland China IP Bypass**: Ships with a bundled mainland China IPv4/IPv6 CIDR dataset (`cn.nft`) generated from `SagerNet/sing-geoip` (`geoip-cn.srs`) with its snapshot date displayed in LuCI. One-click online updates download `geoip-cn.srs`, decompile it with `sing-box rule-set decompile`, and validate the generated nftables sets with `nft -c` before caching.
  - **Selective Port Interception**: Only intercepts common ports by default (`53, 80, 443, 853, 3478, 3479, 5222, 5349, 8443, 19302, 19305`) while bypassing bulk traffic.
  - **Smart Local & Forwarded Traffic Bypass**: Automatically bypasses private/reserved addresses and inbound port forwards (DNAT). Intercepts router-originated traffic using the same port list while exempting DHCPv4/DHCPv6 and NTP (UDP 123), and allowing bypass via packet mark `0x08000000`.

- **LAN Access Control (ACL) & Domain Rules**
  - Supports selecting specific LAN/VLAN **Listen interfaces**, three ACL modes (**All LAN devices**, **Bypass listed devices**, and **Proxy listed devices only** by MAC, IPv4, IPv6, or CIDR), **Global proxy clients** (full-port TCP/UDP proxy bypassing mainland lists), and **Direct / Proxy domain rules** (`/etc/singgate/direct.txt`, `/etc/singgate/proxy.txt`, with optional `dnsmasq-full` `nftset` force-proxy support).

- **Integrated Official sing-box Dashboard & Live Log Level Control**
  - One-click toggle in **Proxy settings** for sing-box's native gRPC-Web `api` service and the official [sing-box-dashboard](https://github.com/SagerNet/sing-box-dashboard) (`/dashboard/`), with customizable port, secret, and automatic proxy-detoured downloads.
  - **Status & logs** provides Baidu/Google connectivity checks, SingGate and `sing-box` log viewers, and real-time `log_level` (`error` / `warn` / `info` / `debug`) switching (automatically restarting the service when running).

- **Designed to Coexist with MimoGate**
  - All system identifiers (TUN interface, route table, fwmark bits, default panel port, default DNS inbound port) are separated from MimoGate so both apps can be installed on the same router without conflict.

---

## Repository Structure

```text
.
├── luci-app-singgate/   # SingGate LuCI app (depends on luci-base, luci-app-firewall, sing-box, kmod-tun, kmod-nft-tproxy, firewall4, ca-bundle)
└── sing-box/            # OpenWrt package for sing-box v1.15.0-beta.1
```

---

## Requirements & Build

- OpenWrt / ImmortalWrt with `firewall4` (`nftables`), recommended OpenWrt 25.12+ (optional `dnsmasq-full` for `nftset` force-proxy of mainland-IP domains).
- **`sing-box >= 1.14`** (recommended: the `sing-box` `1.15.0-beta.1` package in this repository) for native `api` service dashboard support and the default `config.default.json` template.

Clone this repository into your OpenWrt source tree / SDK under `package/`:

```bash
git clone https://github.com/coffeelb/SingGate.git package/singgate
make menuconfig
```

Select:
- `LuCI` -> `3. Applications` -> `luci-app-singgate`
- `Network` -> `sing-box`

Compile:

```bash
make package/singgate/sing-box/compile V=s
make package/singgate/luci-app-singgate/compile V=s
```

---

## Quick Start

1. **(Optional) Review DNS & Routing Skeleton**: Open **Services -> SingGate -> Configuration editor** to inspect or customize the DNS/routing/`rule_set` skeleton (or click **Load default config** -> **Check** -> **Save**). On fresh installs, `/usr/share/singgate/config.default.json` is used automatically until you save a custom `/etc/singgate/config.json`.
2. **Add a Proxy Node**: Go to **Services -> SingGate -> Node management**, click **Add** (or **Import share links** to paste node URIs locally), configure your server details, and click **Save & Apply**.
3. **Select Active Node & Inbound Mode**: Go to **Services -> SingGate -> Proxy settings**, choose your node under **Active node** (selecting a node enables SingGate; `Disabled` stops it), pick **Inbound mode** (`TProxy` on port `7894` or `TUN` with MTU `9000`), and click **Save & Apply**.
4. **Verify & Troubleshoot**: Go to **Services -> SingGate -> Status & logs** to run Baidu/Google connectivity checks, adjust **Log level** (`error` / `warn` / `info` / `debug`), and monitor **SingGate log** and **sing-box log**.

> [!IMPORTANT]
> **Upgrading from 0.3.2 / earlier 0.3.3**:
> - `singgate.config.enabled` has been replaced by `singgate.config.active_node` (the `99-singgate-uci` script automatically removes `enabled` and initializes `active_node`, `inbound_mode`, `tproxy_port`, `tun_mtu`, and `log_level`).
> - Proxy nodes, `tproxy`/`tun` inbounds, `clash_api`/`api` services, `route.default_mark`, `experimental.cache_file`, and top-level `"log"` are no longer defined inside `/etc/singgate/config.json`. If you upgraded with a previously saved `config.json`, recreate your proxy node under **Node management**, then remove those UI-managed/runtime-injected sections from **Configuration editor** (or click **Load default config** and **Save**), and select the node in **Proxy settings**.

---

## Reserved Values & Coexistence with MimoGate

| Parameter | MimoGate | SingGate |
| :--- | :--- | :--- |
| TUN Interface | `mimogate0` | `singgate0` |
| Policy Route Table / Pref | `10900` | `10901` |
| Packet Mark (TUN / Core) | `0x40000000` / `0x20000000` | `0x10000000` / `0x08000000` |
| Default Panel Port | `9090` (`/ui/`) | `9091` (`/dashboard/`) |
| Default DNS Inbound Port | `1053` | `1054` (auto-detected from `dns-in`) |

- **Config files** (preserved across `sysupgrade`): `/etc/config/singgate`, `/etc/singgate/config.json`, `/etc/singgate/direct.txt`, `/etc/singgate/proxy.txt`
- **Mainland China IP cache**: `/etc/singgate/cn.nft` (bundled snapshot at `/usr/share/singgate/cn.nft`)
- **Runtime logs**: `/var/log/singgate/singgate.log`, `/var/log/singgate/sing-box.log`

---

## Acknowledgments

- [HomeProxy](https://github.com/immortalwrt/homeproxy) (HP) — LuCI interface design and layout inspiration
- [SagerNet / sing-box](https://github.com/SagerNet/sing-box) — Core proxy engine
- [SagerNet / sing-box-dashboard](https://github.com/SagerNet/sing-box-dashboard) — Official web dashboard
- [SagerNet / sing-geoip](https://github.com/SagerNet/sing-geoip) & [SagerNet / sing-geosite](https://github.com/SagerNet/sing-geosite) — Official rule sets

---

## License

- `luci-app-singgate` is licensed under the [GNU General Public License v3.0](LICENSE) (`GPL-3.0-only`).
- `sing-box` is licensed under `GPL-3.0-or-later`.
