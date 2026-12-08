# SingGate

**SingGate** (`luci-app-singgate`) is a minimal, lightweight LuCI app for [sing-box](https://github.com/SagerNet/sing-box) on OpenWrt (`firewall4` / `nftables`).

Instead of bloated form-based node and rule generators, it focuses on **service control, direct raw JSON/JSONC editing, and high-performance nftables transparent proxying**, offering a clean, stable, and predictable router proxy experience for users familiar with sing-box configurations.

> [!NOTE]
> The LuCI interface design and layout take inspiration from [HomeProxy](https://github.com/immortalwrt/homeproxy) (HP). Special thanks to the HomeProxy project.

---

## Highlights & Features

- **Minimal & Non-Intrusive Raw JSON/JSONC**
  - Preserves your saved `/etc/singgate/config.json` (including comments) intact and merges runtime overrides into `/var/run/singgate/singgate.json` via OpenWrt `ucode`, automatically setting `singgate0`, `auto_route: false`, `auto_redirect: false`, `route.default_mark`, and panel API settings.

- **Dedicated nftables Transparent Proxy & Kernel-Level Split Routing (TUN & TProxy Auto-Detect)**
  - Automatically adapts between **TUN** (`type: "tun"`) and **TProxy** (`type: "tproxy"`) based on the inbound in your `config.json`, managing its own `table inet singgate` firewall rules and policy routing without relying on sing-box's `auto_route` / `auto_redirect` (no `kmod-nft-queue` required).
  - **Official sing-box Mainland China IP Bypass**: Ships with a bundled mainland China IPv4/IPv6 CIDR dataset (`cn.nft`) generated from `SagerNet/sing-geoip` (`geoip-cn.srs`) with its snapshot date displayed in LuCI. One-click online updates download `geoip-cn.srs`, decompile it with `sing-box rule-set decompile`, and validate the generated nftables sets with `nft -c` before caching.
  - **Selective Port Interception**: Only intercepts common ports by default (`53, 80, 443, 853, 3478, 3479, 5222, 5349, 8443, 19302, 19305`) while bypassing bulk traffic. Automatically detects `fakeip` IPv4/IPv6 ranges in your config and routes them regardless of port.
  - **Smart Local & Forwarded Traffic Bypass**: Automatically bypasses private/reserved addresses and inbound port forwards (DNAT). Intercepts router-originated traffic using the same port list (and `fakeip` range matching) while exempting DHCPv4/DHCPv6 and NTP (UDP 123), and allowing bypass via packet mark `0x08000000`.

- **LAN Access Control (ACL) & Direct DNS Bypass**
  - Supports selecting specific LAN/VLAN **Listen interfaces**, and three ACL modes: **All LAN devices**, **Bypass listed devices**, and **Proxy listed devices only** (by MAC, IPv4, IPv6, or CIDR).
  - Automatically DNATs bypassed devices' router-bound IPv4 DNS queries (port 53) to direct DNS (`223.5.5.5` by default; customizable via UCI `singgate.config.direct_dns`) and rejects router-bound IPv6 DNS queries so dual-stack clients fall back cleanly.

- **Integrated Official sing-box Dashboard**
  - One-click toggle in Settings for sing-box's native gRPC-Web `api` service and the official [sing-box-dashboard](https://github.com/SagerNet/sing-box-dashboard) (`/dashboard/`), with customizable port, secret, and automatic proxy-detoured downloads.

- **Designed to Coexist with MimoGate**
  - All system identifiers (TUN interface, route table, fwmark bits, default panel port, default DNS inbound port) are separated from MimoGate so both apps can be installed on the same router without conflict.

---

## Repository Structure

```text
.
├── luci-app-singgate/   # SingGate LuCI app (depends on luci-base, sing-box, kmod-tun, firewall4, ca-bundle)
└── sing-box/            # OpenWrt package for sing-box v1.15.0-alpha.15
```

---

## Requirements & Build

- OpenWrt / ImmortalWrt with `firewall4` (`nftables`), recommended OpenWrt 25.12+.
- **`sing-box >= 1.14`** (recommended: the `sing-box` `1.15.0-alpha.15` package in this repository) for native `api` service dashboard support and the default `config.default.json` template.

Clone this repository into your OpenWrt source tree / SDK under `package/`:

```bash
git clone https://github.com/coffeelb/singgate.git package/singgate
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

1. Open LuCI and navigate to **Services -> SingGate -> Config**.
2. Click **Load default config** (uses **TProxy** TCP+UDP on port `7894` by default, or paste your own sing-box JSON/JSONC configuration with a single `tproxy` or `tun` inbound), fill in your proxy outbound settings, then click **Check** and **Save**.
3. Go to **Settings**, enable **Proxy switch**, and click **Save & Apply** to start SingGate.
4. Use **Logs** to run Baidu/Google connectivity checks and monitor **SingGate log** and **sing-box log**.

### Switching to TUN Mode (Optional)

SingGate defaults to **TProxy (TCP + UDP)** for lower CPU usage and higher throughput. If you prefer **TUN** mode, replace the `tproxy` object in `inbounds` with the following JSON and click **Save & Apply** (SingGate will automatically switch firewall rules and policy routing to `singgate0`):

```json
{
  "type": "tun",
  "tag": "tun-in",
  "interface_name": "singgate0",
  "address": [
    "172.19.0.1/30",
    "fdfe:dcba:9876::1/126"
  ],
  "mtu": 9000,
  "auto_route": false,
  "auto_redirect": false
}
```

---

## Reserved Values & Coexistence with MimoGate

| Parameter | MimoGate | SingGate |
| :--- | :--- | :--- |
| TUN Interface | `mimogate0` | `singgate0` |
| Policy Route Table / Pref | `10900` | `10901` |
| Packet Mark (TUN / Core) | `0x40000000` / `0x20000000` | `0x10000000` / `0x08000000` |
| Default Panel Port | `9090` (`/ui/`) | `9091` (`/dashboard/`) |
| Default DNS Inbound Port | `1053` | `1054` (auto-detected from `dns-in`) |

- **Config files** (preserved across `sysupgrade`): `/etc/config/singgate`, `/etc/singgate/config.json`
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
