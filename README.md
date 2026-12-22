[Français](README.fr.md) | English

# RouteWard

Process-aware network routing and proxy chaining toolkit written in Rust, with a native desktop interface built on `tao` + `wry` (WebView2) and **ThemeForge**.

## Getting Started (No Networking Knowledge Needed)

A **proxy** is a middleman server on the Internet: your apps talk to it, and it talks to websites for them, so websites see the proxy's address instead of yours. RouteWard decides, app by app, what goes through it.

1. Install RouteWard with the `.msi` installer.
2. Open **RouteWard** from the Start menu.
3. Follow the setup assistant: paste the proxy link you were given, or choose **No proxy** if you do not have one.
4. Click **Start** (the first time, Windows asks for administrator approval once, to install the background service), then check **Verify my protection**.

Protection starts by itself at every boot and is remembered after a restart. Closing the window keeps RouteWard in the system tray. If you ever lose your Internet connection, use the Start menu shortcut **RouteWard - Restore Internet** or follow [Troubleshooting, section 0](docs/troubleshooting.md#0-i-have-no-internet-anymore).

If an app or a website stops working, open **Activity**, then **Blocked**: RouteWard lists what it stopped, explains why in plain words, and lets you unblock it with an undo (see [Troubleshooting, section 16](docs/troubleshooting.md#16-what-is-blocked-why-and-how-to-unblock-it)).

## License and Author

- **Author:** Julien Bombled
- **License:** Apache License, Version 2.0 (see [LICENSE](LICENSE) and [NOTICE](NOTICE))

## Technical Overview: Capabilities and Status (for Technical Readers)

> Everything below is aimed at technical readers. To simply use RouteWard, the section above and the [Troubleshooting guide](docs/troubleshooting.md) are enough.

- **Transparent OS Interception (`routeward-core::interceptor`)**: Captures outbound dual-stack **IPv4 and IPv6** TCP, UDP, and port `53` DNS traffic from unmodified applications via **WinDivert 2.2** on Windows and **`nftables` (`table ip` + `table ip6`) + `TPROXY`** on Linux, alongside explicit local SOCKS5 (`127.0.0.1:10808` / `[::1]:10808`) and HTTP CONNECT (`127.0.0.1:10809` / `[::1]:10809`) relay listeners.
- **Process Attribution (`routeward-core::process`)**: Maps active IPv4 and IPv6 TCP and UDP sockets to owning PIDs and executable paths using WinDivert `SOCKET` + Windows IP Helper (`GetExtendedTcpTable` / `GetExtendedUdpTable` for `AF_INET` and `AF_INET6`) and Linux **`NETLINK_SOCK_DIAG`** (`AF_INET` / `AF_INET6`) with `/proc/net/{tcp,udp,tcp6,udp6}` + `/proc/<pid>/exe` fallback.
- **Anti-Leak DNS Engine (`routeward-core::dns`)**: Allocates virtual RFC 2544 (`198.18.0.0/15`) Fake-IP addresses (including IPv6 DNS `A` synthesis + `AAAA` NODATA) or tunnels DNS-over-TCP through proxies, gates DoT port `853` via `blockEncryptedDnsBypass`, blocks Mozilla DoH canary domains, and selectively bypasses Active Directory and local/private zones.
- **Kill-Switch & Leak Guards (`routeward-core::interceptor`)**: Enforces fail-closed `Proxy`/`Chain` routing when `killSwitchEnabled = true`, rejects QUIC (`UDP 443`) by default, and guards against public-domain LLMNR (`5355`), mDNS (`5353`), and NetBIOS-NS (`137`) leaks.
- **Proxy Chaining & Protocols (`routeward-core::proxy`)**: Supports **SOCKS4/SOCKS4a**, **SOCKS5** (`CONNECT` and `UDP ASSOCIATE`, RFC 1928/1929), and **HTTP / HTTPS** (`CONNECT` over TLS with optional `tlsSkipVerify` and Windows **SSPI `Negotiate`/`NTLM`** corporate proxy authentication), with multi-hop sequence, failover, lowest-latency, and round-robin group strategies.
- **Priority Rule Engine & Browser/PAC Routing (`routeward-core::rules`, `routeward-core::pac`)**: Evaluates routing rules by executable wildcard (plus running/installed system app picker), binary path, domain wildcard/regex (`!pattern` exclusions supported across processes, domains, and CIDRs), HTTP `Host:` header inspection + TLS `ClientHello` SNI inspection, IPv4/IPv6 CIDR subnet, port range, and protocol (`TCP`/`UDP`/`ANY`). Includes a **FoxyProxy JSON importer**, local dynamic PAC endpoint (`http://127.0.0.1:10811/proxy.pac`), Windows `AutoConfigURL` PAC toggle, and an Edge FoxyProxy preset without requiring any browser extension.
- **System Service, Named Profiles & Packaging (`routeward service`, `packaging/`)**: Supports native Windows SCM service lifecycle (`install`, `uninstall`, `start`, `stop`, `status`, `restore` after MSI upgrades) with `--allow-sid` Named Pipe SDDL scoping, named multi-profile persistence & fast switching, Windows logon autostart, Linux `systemd` (`routeward.service`), `.deb` / Windows ZIP / **Windows WiX `.msi`** builders (the MSI and the release ZIP bundle WinDivert 2.2.2), and `.github/workflows/release.yml`.
- **Daily Rolling File Logger (`routeward-core::logger`)**: Writes thread-safe logs to dedicated daemon/user OS log directories, toggleable at runtime via `enableLogging`.
- **ThemeForge Desktop UI (`apps/desktop` & `ui/`)**: Standalone `tao` + `wry` desktop window styled with the 16 canonical ThemeForge Oklab palettes + `HighContrast` and 9 accent tints, organized into 5 use-case tabs (`Home`, `My apps and sites`, `My Proxy`, `Activity`, `Settings`) with **Simple** and **Advanced (Expert)** modes, a guided 3-step setup wizard (link, manual host/port, or auto-detection + live connection check + auto-enable), 1-click **Verify my protection** (Before/After IP check), **"App not working?"** guided troubleshooter with humanized reasons, temporary pause (`15m`/`1h`) with auto-resume, automatic URL-to-domain normalization, plain-language **"Where does a website go?"** tester, shadowed-rule detection with 1-click **Move first**, 1-click protection and Local LAN compatibility packs, **Undo** toasts, 1-click clipboard proxy paste and drag-and-drop `.json`/`.txt` import, automatic backup proxy failover, **Make Primary** proxy switching, existing proxy auto-detection, Wi-Fi auto profile switching, soft reset to defaults with automatic backup, 2-step delete confirmations, FoxyProxy JSON import modal, Activity friendly app names + `errorDetail` diagnostics + CSV/JSON export, named profile switcher, and a dynamic Windows System Tray (colored status icon, 1-click **Start Service**, **Pause 15 min**, and native Windows outage alerts).
- **Current Scope**: RouteWard provides dual-stack IPv4 and IPv6 transparent TCP, UDP (`TPROXY` / `WinDivert`), and port `53` DNS interception with Fake-IP, TLS SNI + HTTP `Host:` inspection, SOCKS4/SOCKS5/HTTP/HTTPS (+ Windows SSPI), local PAC + FoxyProxy import (`msedge.exe`), QUIC (`UDP 443`) rejection, configurable DoT (`853`) blocking + Mozilla DoH canary protection, Windows `.msi` / Service / Linux `systemd` packaging, Windows System Tray & UAC 1-click service start, and modular Rust desktop + React/Vitest 5-tab UI components.

## Install on Linux

1. Install the package: `sudo apt install ./routeward_*.deb`
2. Let your account reach the service: `sudo usermod -aG routeward $USER`, then log out and back in.
3. Start the service: `sudo systemctl enable --now routeward`
4. Start RouteWard from the applications menu.

The window needs `libwebkit2gtk-4.1` and GTK 3, which the package depends on, so `apt` installs them with RouteWard.

## Documentation

- [Architecture](docs/architecture.md) ([Français](docs/fr/architecture.md))
- [Build and Installation](docs/build.md) ([Français](docs/fr/build.md))
- [Maintenance](docs/maintenance.md) ([Français](docs/fr/maintenance.md))
- [Troubleshooting](docs/troubleshooting.md) ([Français](docs/fr/troubleshooting.md))
- [Windows Testing](docs/windows-testing.md) ([Français](docs/fr/windows-testing.md))
- [Contributing & Versioning](CONTRIBUTING.md) ([Français](CONTRIBUTING.fr.md))

## Branding Assets

Application icons and brand vectors live in [`assets/branding/`](assets/branding/):
- `routeward-icon.svg` and `routeward-glyph.svg` (Drakul vector masters)
- `routeward-16.png` through `routeward-512.png`, `routeward.ico` (embedded in Windows binaries via `embed-resource`), and `routeward-32.rgba` / `routeward-256.rgba` (used by `tao` for window and taskbar icons)
- `preview.html` (visual verification sheet of the rasterized PNGs on dark and light backgrounds)
- Regenerate all raster assets from `routeward-icon.svg` using headless Microsoft Edge and PowerShell: `powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\branding\build-icons.ps1`

## Build and Run

```powershell
# Build the frontend bundle first
Set-Location ui
npm ci
npm run build
Set-Location ..

# Run Rust unit tests across the workspace
cargo test --workspace

# Evaluate a routing rule from the CLI
cargo run -p routeward-cli -- eval --process firefox.exe --host api.github.com --port 443

# Build the native desktop executable
cargo build -p routeward-desktop
```
