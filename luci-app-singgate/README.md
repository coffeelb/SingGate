minimal LuCI app for sing-box: service control + raw JSON config editor

## Firewall, TUN, and TProxy

SingGate uses its own nftables table and policy routes. Requires `sing-box >= 1.14`
(recommended: the bundled `sing-box` `1.15.0-alpha.15` package) for native `api`
service dashboard support and the default DNS/HTTP client configuration. Provide
a sing-box JSON/JSONC configuration containing either a single `tproxy` inbound
(default in `config.default.json`, TCP+UDP on port `7894`) or a single `tun`
inbound. SingGate automatically detects the mode and configures nftables and
policy routing accordingly (`tproxy to :<port>` + `local default dev lo` for
TProxy, `singgate0` for TUN). The app keeps the saved JSON intact and generates
a runtime copy at `/var/run/singgate/singgate.json` with `route.default_mark` set to
`0x08000000` and optional native `api` service with official
`sing-box-dashboard` (`/dashboard/`) managed from LuCI.

To switch from the default `tproxy` inbound to `tun`, replace the `tproxy`
object in `inbounds` with:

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

The `ports` list in `/etc/config/singgate` selects LAN and router-originated
TCP/UDP ports (DHCPv4/DHCPv6 client traffic and real-IP NTP on UDP 123 are
always exempted; router-originated VPN clients such as WireGuard can also set
packet mark `0x08000000` to bypass SingGate). Private and local destinations,
inbound port forwards, and mainland China destinations are bypassed.

SingGate uses route table and priority `10901`, packet mark bits `0x10000000`
and `0x08000000`, default panel port `9091`, default DNS inbound port `1054`,
and firewall4's automatic includes. These defaults are separated from MimoGate
(`mimogate0`, table `10900`, marks `0x40000000`/`0x20000000`, panel `9090`,
DNS `1053`) so both packages can coexist on the same router.

SingGate loads a cached mainland China IPv4/IPv6 list (`/etc/singgate/cn.nft`)
when present, or falls back to the bundled snapshot. Manual updates in LuCI
download `geoip-cn.srs` from `SagerNet/sing-geoip`, decompile it via
`sing-box rule-set decompile`, validate the resulting nftables sets, and save
the cache for the next restart.

The bundled `cn.nft` is generated from `SagerNet/sing-geoip` (`rule-set`
branch, `geoip-cn.srs`) and is distributed under GPL-3.0 (see `LICENSE`).
