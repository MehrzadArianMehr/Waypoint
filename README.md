# Waypoint

<img src="Resources/Waypoint.svg" width="128" alt="An early Macintosh with blue accents on a white background">

Waypoint Route Lab is a macOS 15+ prototype for importing profiles, measuring routes, and previewing a routing decision before enabling a system tunnel.

1. Run `./scripts/build-app.sh`, then open `dist/Waypoint.app`.
2. Import a standard HTTP CONNECT or SOCKS5 proxy URL. VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC and WireGuard endpoint metadata can be previewed. You can also paste a plain-text or Base64 subscription body; unsupported entries are counted without displaying their contents. This version does not fetch subscription URLs.
3. Enter an HTTP(S) URL you intend to probe and select **Measure Routes**. A profile is considered reachable when that URL returns a 2xx response and macOS confirms it used the requested proxy. Some destinations, such as localhost, bypass proxies on macOS.
4. Preview a destination, or create an exact-domain/domain-suffix override. `.ir` and local names default to Direct; other destinations choose the fastest measured proxy with a small switching margin. The tool reports when no proxy is eligible.
5. In **DNS lookup**, use an HTTPS JSON DNS resolver to look up A records for the preview destination. This is a one-off diagnostic and does not change system DNS.

This prototype uses ephemeral sessions and does not apply machine-wide proxy, DNS or VPN settings. It does not save imported secrets after quitting. The additional protocols are metadata-only; they are not connected to a tunnel or a sing-box runtime. There is no domain or connection log for other applications. A real tunnel build needs a configured macOS Network Extension signing/provisioning setup and a pinned libbox integration.

Run `swift run waypoint-check` for local routing and parser checks. Optionally pass a URL to test the Direct probe against a server you control.
