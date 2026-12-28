<a href="https://github.com/MehrzadArianMehr/Waypoint/releases/latest"><img src="docs/readme/hero.png" width="100%" alt="Waypoint. One switch. The fastest road."></a>

<p align="center">
  <a href="https://github.com/MehrzadArianMehr/Waypoint/releases/latest">Download ›</a>&nbsp;&nbsp;&nbsp;&nbsp;<a href="#install">How to start ›</a>
  <br>
  <sub>macOS 15 or later · Intel and Apple Silicon</sub>
</p>

<p align="center">
  <img src="docs/readme/stat-1.png" width="49%" alt="">
  <img src="docs/readme/stat-2.png" width="49%" alt="">
</p>

<br>

One place for every VPN on your Mac. Waypoint finds the VPN apps you have, measures their servers, connects through the best one, and can send your traffic through several servers in a row.

## What it does

- **Finds your VPN apps.** It knows 738 VPN and proxy apps by name, and recognizes others by how they are built.
- **Checks the road in order.** First your modem, then Google without a VPN, then the servers. You see which part is broken.
- **Ranks servers.** Each one gets five pings and a real web request through it. Lost packets count against it. A server gets a second try before it counts as dead.
  - **Quick** checks the ten best servers from last time.
  - **Advanced** checks every server.
- **Multi-hop.** Your traffic visits two or more servers in a row, for example Germany and then the USA. The first server knows your address but not where you go. The last one knows where you go but not your address. While a route is set, scans skip every stop after the first, so those servers never see your address.
- **Chooses a road per site.** Iranian sites go direct and the rest goes through the VPN. You can change that for any site while connected.
- **Recovers by itself.** When a server stops answering, Waypoint moves to another one.

## Install

1. In the [latest release](https://github.com/MehrzadArianMehr/Waypoint/releases/latest), choose **ARM64** for Apple Silicon or **Intel** for an Intel Mac. **Universal** works on both. All three ZIPs include the connection engine.
2. Download `SHA256SUMS-<version>` from the same release. In Terminal, type `shasum -a 256` followed by a space, drag the ZIP into the window and press Return. Check that the result matches the entry for your ZIP before opening it.
3. Unzip the file and move Waypoint to **Applications**. The app isn't notarized. If macOS blocks it and you trust the download, choose **System Settings → Privacy & Security → Open Anyway** after the first launch attempt.

## Add servers

| From | How |
|---|---|
| Another VPN app | **VPN Apps**, then **Copy Servers** |
| A provider | Paste the subscription address or server links under **Servers** |
| WireGuard or OpenVPN | Choose the `.conf` or `.ovpn` file |

It connects with VLESS (also Reality and Vision), VMess, Trojan, Shadowsocks, Hysteria2, TUIC, AnyTLS, WireGuard, OpenVPN, SOCKS5 and HTTP.

**nekoray** is read in its own format. For other apps, Waypoint looks for links, subscriptions and configurations in their saved data. Some apps encrypt that data. If nothing is found, copy the subscription link out of the app and paste it.

**ExpressVPN** doesn't reveal its servers' addresses, so they can't be ranked with the others. Waypoint can switch its location. When ExpressVPN is on, it becomes the first stop of your route. To make it the last stop, add one of the manual OpenVPN files from your ExpressVPN account.

## What it covers

Choose this under **Settings**:

- **Whole Mac** covers every app. macOS asks for your password the first time you connect, and not again until an update changes the connection engine. Waypoint then checks that site names are looked up through the VPN, and tells you if they aren't.
- **Browsers and apps that use the Mac's proxy** needs no password. Some apps ignore the proxy.
- **Only apps I set up myself** opens a local proxy at `127.0.0.1:17890` and changes nothing else.

## Limits

- **Whole Mac** has been tested in parts, but not yet as a complete connection. If it gives you trouble, use the proxy setting.
- With the proxy settings, an Iranian site that is missing from the list goes through the VPN. Add it under **Sites** to send it direct.
- There is no kill switch. If the engine stops, Waypoint tells you, but apps go back to your normal connection.
- A chain of servers makes you harder to trace. It doesn't make you anonymous: sites still recognize accounts, cookies and browsers.
- XHTTP, mKCP and ShadowsocksR servers aren't supported. Hysteria2 and TUIC can't come right after a Shadowsocks server.

## Build it

You need the macOS command-line developer tools and [Go](https://go.dev/dl) 1.24 or later.

```bash
scripts/build-app.sh
```

This writes `dist/Waypoint.app` for both architectures. The first run also builds the connection engine from source, which takes several minutes.

```bash
swift run waypoint-check
```

This tests the parsers, the ranking and the routing rules. To also send real traffic through a local server for every protocol, and through chains of them:

```bash
swift run waypoint-check --live .engine/sing-box .engine
```

## Your data

Servers and their passwords are kept in `~/Library/Application Support/Waypoint/state.json`, which only your account can read. Waypoint has no analytics and no server of its own. It asks `api.github.com` for new versions unless you turn that off in Settings. The connection check contacts `google.com`, and a scan contacts your servers and `gstatic.com`. Waypoint loads a subscription it finds in another app only after you approve its address.

## Credits

The connection engine is [sing-box](https://github.com/SagerNet/sing-box) 1.14.10, a separate program under the GPL version 3. Its license is inside the app. The lists of Iranian sites and addresses come from [sing-geosite](https://github.com/SagerNet/sing-geosite) and [sing-geoip](https://github.com/SagerNet/sing-geoip), which includes GeoLite2 data created by MaxMind. The app list was compiled from Homebrew, winget, the App Store and the apps' own source code.

## License

© 2026 Mehrzad ArianMehr. All rights reserved. You can use the releases and build the source for personal use. Copying, redistributing or reusing the code in another product requires written permission. See [LICENSE](LICENSE).
