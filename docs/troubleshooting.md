[Français](fr/troubleshooting.md) | English

# Troubleshooting

## 0. I Have No Internet Anymore

Do these steps in order. Stop as soon as your Internet works again. One action per line.

**Step A - Use the Start menu shortcut (no administrator rights needed)**

- [ ] Open the Start menu.
- [ ] Type `RouteWard - Restore Internet`.
- [ ] Click it.
- [ ] Wait a few seconds, then try a website.

This shortcut runs `routeward recover --pause-at-end`: it turns protection off and restores your Windows proxy settings.

**Step B - Pause from the tray icon**

- [ ] Find the RouteWard icon near the clock (click the small arrow if it is hidden).
- [ ] Right-click the icon.
- [ ] Click **Pause 15 min**.
- [ ] Try a website. Protection resumes by itself when the pause ends.

**Step C - Turn the Windows proxy off by hand**

- [ ] Open Windows **Settings**.
- [ ] Go to **Network & Internet > Proxy**.
- [ ] Turn **Use a proxy server** off.
- [ ] Turn **Use setup script** off.
- [ ] Try a website.

**Step D - Stop the service (advanced users)**

- [ ] Open a terminal as Administrator.
- [ ] Run `routeward service stop`.
- [ ] Try a website.

**Step E - Uninstall (last resort)**

- [ ] Open Windows **Settings > Apps > Installed apps**.
- [ ] Select **RouteWard** and click **Uninstall**.
- [ ] Restart the computer.

Uninstalling gives back the proxy settings RouteWard changed (see [Uninstalling the MSI](build.md#uninstalling-the-msi-what-is-cleaned-what-is-not)).

From a terminal, `routeward recover` does the same as the Start menu shortcut.

## 0b. Quick Recovery in the Desktop App (Simple Mode)

If an app or website stops loading while protection is active:

- **Unblock in 1 click**: on the **Home** tab, click **App not working?** to list the latest blocked or failed connections and allow the affected app or website **Directly**.
- **Pause briefly without forgetting**: use **Pause 15m** or **Pause 1h** on the **Home** tab; protection resumes automatically when the timer ends.
- **Proxy outage alert**: when a proxy that your traffic uses stops responding, a banner says what happens to your apps. With the kill switch, they are cut and **Pause 15m** is offered. Without it, they connect directly with your real IP address and the first choice is to switch proxies.

What the status on **Home** means:

| Status | Meaning | What to do |
|---|---|---|
| Protected: your proxy responds | A proxy in use answered less than 10 minutes ago | Nothing |
| Proxy seen some time ago | The proxy answered, but not in the last 10 minutes | **Check my proxy now** to be sure |
| No app goes through your proxy | The proxy is ready, but no rule sends anything to it | Choose the apps to protect |
| Your proxy is not responding | The last connection or test through it failed | Test it or switch proxies |
| RouteWard is on but no longer filters traffic | The engine runs, but the traffic interception stopped | **Restart protection** |
| Protection runs outside the background service | A daemon started by hand holds the protection; it keeps running after the window closes | Note the process number shown if you want to stop it |

RouteWard learns whether a proxy answers from your own traffic and from the tests you start. It sends no periodic probe.
- **Restore a clean baseline**: in **Settings**, click **Restore Default Settings**. RouteWard backs up your current profile automatically before resetting.

## 1. Windows Firewall and Reflected Inbound Packets (`TCP 10810`)

**Symptom**:
Intercepted `curl.exe` connections time out after ~63 seconds if Windows Defender Firewall blocks inbound TCP traffic on port `10810`.

**Cause**:
The WinDivert `streamdump` reflection technique rewrites outbound client packets into inbound packets (`Outbound = 0`) addressed to the local transparent TCP relay (`0.0.0.0:10810`). Because Windows evaluates inbound firewall filters on reinjected inbound packets, Windows Firewall must allow inbound TCP traffic to the RouteWard executable on port `10810`.

**Automatic Handling and Manual Cleanup**:
- On startup, `WinDivertInterceptor` automatically creates a scoped inbound rule (`RouteWard_TransparentRelay_10810`, restricted to the `routeward.exe` executable path, `protocol=TCP`, `localport=10810`, `profile=any`) and removes it on clean exit (`Ctrl+C` or `--duration-secs`), logging both actions under `[WindowsFirewall]`.
- If the process was forcefully terminated before cleanup, run `routeward cleanup` or remove the rule manually in an Administrator PowerShell:

```powershell
routeward cleanup
# or directly:
netsh advfirewall firewall delete rule name="RouteWard_TransparentRelay_10810"
```

## 2. Antivirus and EDR Detection of WinDivert (`HackTool` / PUA Alert)

**Symptom**:
Endpoint Detection and Response (EDR) agents or antivirus software quarantine `WinDivert64.sys` / `WinDivert.dll` or raise a security alert classifying WinDivert as a `HackTool` or Potentially Unwanted Application (PUA).

**Cause**:
Although WinDivert is a legitimate open-source packet interception library, some security tools flag its kernel driver because third-party utilities and offensive tools also use it to inspect or modify traffic.

**Resolution**:
- **Never load `WinDivert64.sys` directly on a corporate workstation monitored by an enterprise SOC/EDR** without prior authorization.
- Perform all live packet interception testing inside an isolated virtual machine (for example Hyper-V or VMware).
- RouteWard isolates packet capture behind the `Interceptor` trait (`crates/routeward-core/src/interceptor/backend.rs`) so that an alternative backend (such as a custom Windows Filtering Platform callout driver) can replace WinDivert in enterprise environments.

## 3. `WinDivert.dll` Not Found When Running `routeward run`

**Symptom**:
`routeward run` exits with `errors.interceptor.driver_missing`.

**Resolution**:
WinDivert binaries are never committed to Git. Download and verify the official WinDivert 2.2.2-A binaries using the included PowerShell script:

`WinDivert.dll` is only loaded from under the executable directory (the `windivertDllPaths` entries are resolved against it), so place it next to `routeward.exe` or under `third_party/windivert/bin/` there. The `ROUTEWARD_WINDIVERT_DLL_PATH` override is honoured by debug builds only; release builds ignore it.

```powershell
powershell -ExecutionPolicy Bypass -File .\tools\fetch-windivert.ps1
```

## 4. `WinDivertOpen` Fails with Win32 Error 5 (`ERROR_ACCESS_DENIED`)

**Symptom**:
`routeward run` exits with `WinDivertOpen(SOCKET) failed with Win32 error 5`.

**Resolution**:
Loading and opening the WinDivert kernel filter requires **Administrator** privileges. Launch PowerShell as Administrator inside your test VM and run `routeward run --duration-secs 60`.

## 5. Linux `nftables` Interception and Orphaned Table Cleanup (`table ip routeward`)

**Symptom**:
- `routeward run` exits with `errors.interceptor.not_root` or `errors.interceptor.nft_missing`.
- Or, if both `routeward` and its pipe-linked fail-open watchdog were killed simultaneously, outbound IPv4 TCP traffic remains redirected to `:10810` and fails to connect.
- Or, with `securityPolicy.killSwitchEnabled = true`, the daemon crashed or was killed and the host failed closed: the nftables table `inet routeward_ks` drops all outgoing traffic except loopback, established connections, DHCP, IPv6 neighbour discovery and MLD. Check with `sudo nft list table inet routeward_ks`; systemd restarts the daemon after the crash (`Restart=on-failure`), but with interception stopped, so the block table stays in place. To lift it, run `sudo routeward cleanup --force`, start interception again with `routeward ctl start`, or restart the service cleanly with `sudo systemctl restart routeward`. On Windows a crash still fails open.

**Resolution**:
- Ensure `routeward` is executed as `root` (`sudo routeward run`) and that the `nftables` package (`nft` binary) is installed.
- To remove an orphaned `table ip routeward` ruleset at any time, run:

```bash
sudo routeward cleanup
# or directly:
sudo nft delete table ip routeward
```

## 6. `routeward-desktop` Fails to Compile Because `ui/dist` Is Missing

**Symptom**:
Compiler error in `apps/desktop/src/main.rs` complaining that `../../../ui/dist/index.html` does not exist.

**Resolution**:
Build the frontend bundle before compiling `routeward-desktop`:

```powershell
Set-Location ui
npm install
npm run build
Set-Location ..
cargo build -p routeward-desktop
```

## 7. `WinDivert.dll` Missing After Installing the Windows `.msi`

**Symptom**:
The `.msi` installer succeeded, but launching routing fails because `WinDivert.dll` is not present in the installation folder (release `.msi` packages bundle WinDivert 2.2.2; this happens with a locally built `.msi` made without `-IncludeWinDivert`, or after a manual removal of the files).

**Resolution**:
Run the bundled `fetch-windivert.ps1` script from an elevated PowerShell prompt to download and verify WinDivert directly into `C:\Program Files\RouteWard\`:

```powershell
& "C:\Program Files\RouteWard\fetch-windivert.ps1" -OutputDirectory "C:\Program Files\RouteWard"
```

## 8. Local PAC Server (`http://127.0.0.1:10811/proxy.pac`) or Edge Routing Issues

**Symptom**:
Microsoft Edge or WinINET applications still connect directly (or fail to fetch the PAC script) after enabling system PAC mode or importing FoxyProxy patterns.

**Resolution**:
1. Confirm the daemon is running so `http://127.0.0.1:10811/proxy.pac` returns HTTP `200`.
2. Ensure Windows `AutoConfigURL` under `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings` uses the loopback `http://127.0.0.1:<port>/...` URL (RouteWard rejects non-loopback URLs).
3. Review `!` exclusion patterns (`preset-edge-foxyproxy` excludes `localhost`, `*.local`, `*.lan`, `*.internal`, and RFC1918 CIDRs) and rule priority order, or disable system PAC in Settings to clear `AutoConfigURL`.

## 9. Corporate HTTPS Proxy Failures (`407 Negotiate` / `NTLM` or Self-Signed CA)

**Symptom**:
Connections through an upstream `http` or `https` proxy fail with authentication errors (`407 Proxy Authentication Required`) or TLS certificate validation errors in Activity `errorDetail`.

**Resolution**:
- **Windows SSPI (`Negotiate` / `NTLM`)**: Leave username and password empty on the upstream node to authenticate with the active Windows session, or supply explicit credentials if basic authentication is required.
- **Basic credentials**: Basic credentials are no longer sent pre-emptively to a plaintext HTTP proxy. RouteWard first sends `CONNECT` without credentials and answers a `407` that offers `Basic` with them; over an `https` proxy node (TLS) they are still sent on the first request.
- **Self-signed inspection proxies**: Enable `tlsSkipVerify` on the `https` proxy node only when connecting to a trusted enterprise proxy whose root CA is not in the system trust store.

## 10. Named Profiles Permission Error (`profiles/` Directory)

**Symptom**:
Listing, saving, or switching named profiles fails when running with elevated privileges.

**Resolution**:
Verify that `%ProgramData%\RouteWard\profiles` (Windows) or `/etc/routeward/profiles` (Linux) is a regular directory rather than a symlink, and ensure its ownership and ACLs grant access only to the daemon account (`Administrators` / `SYSTEM` on Windows, `root` on Linux).

## 11. Windows UAC Service Start Fails Immediately (`insecure_profile` or Exit Code)

**Symptom**:
Clicking **Start Service** and accepting the Windows UAC prompt does not connect the daemon and shows an error toast or logs an early daemon exit in `%LOCALAPPDATA%\RouteWard\logs`.

**Resolution**:
1. Inspect `%LOCALAPPDATA%\RouteWard\logs` for the exact exit code returned by `routeward.exe daemon` (exit `10`: missing elevation, `11`: insecure `%ProgramData%\RouteWard` ownership or ACLs, `12`: local IPC bind error).
2. If exit `11` is reported because a pre-existing `C:\ProgramData\RouteWard\active_profile.json` or symlink/junction has non-admin permissions, run the following check in an elevated PowerShell prompt to verify ACLs and remove untrusted pre-existing state:

```powershell
icacls "C:\ProgramData\RouteWard"
```

## 12. Host Is a DNS Server

**Symptom**:
A DNS server running on the same machine (the Windows DNS Server role `dns.exe`, or `named`, `unbound`, `dnsmasq`, `pihole-FTL`, `pdns_recursor`, `kresd`, `dnsdist`, `coredns` on Linux) answers its own clients with `198.18.x.x` addresses, or caches them.

**Cause**:
A DNS server recurses to the Internet over port `53`. With Fake-IP on, RouteWard answers every port `53` query with a Fake-IP, so the server would cache and serve addresses that only exist inside RouteWard.

**Behavior**:
- **Exempt by default**: on Windows only `%SystemRoot%\System32\dns.exe` (a `dns.exe` anywhere else is not exempt); on Linux the executables `named`, `unbound`, `dnsmasq`, `pihole-FTL`, `pdns_recursor`, `kresd`, `dnsdist` and `coredns`, and only when the binary lives in `/usr/sbin`, `/usr/bin`, `/usr/local/sbin`, `/usr/local/bin` or `/usr/libexec`. `svchost.exe`, `systemd-resolved` and RouteWard itself can never be exempt.
- **What exempt means**: the queries of that process leave unmodified (no Fake-IP, no relay). The kill switch and `remoteDnsResolution` do not apply to them.
- **Explicit Block rule**: a Block rule whose `processPatterns` names the process still blocks its DNS queries. The default action and rules without a process pattern do not.
- **DoT**: port `853` stays blocked by `securityPolicy.blockEncryptedDnsBypass`, DNS servers included.
- **Local applications lose Fake-IP**: applications on that host query the local server over loopback, which RouteWard does not capture. They get real addresses, so a domain rule can only match through the TLS SNI or the HTTP `Host:` header.
- **Log**: each exempt process is logged once at `INFO` (`Exempting DNS server process <name> (PID <pid>) from Fake-IP`); each query is logged at `DEBUG`, and a rate-limited `INFO` line summarises the flow.

**Add or remove a process**:
Edit `dnsConfig.dnsServerProcesses` in the profile (omitted from the JSON when empty):

```json
"dnsConfig": {
  "dnsServerProcesses": ["C:\\Tools\\mydns.exe", "!dnsmasq"]
}
```

- A full path or a basename adds a process. On Linux a basename still only matches binaries in the system directories above; on Windows a basename-only entry matches any path.
- `!name` removes a built-in default. Use `!dnsmasq` on desktops where NetworkManager runs `dnsmasq` as a local cache (`dns=dnsmasq`): otherwise their own applications would stop getting Fake-IP.
- Empty entries, a bare `*`, and any pattern that would match `svchost.exe`, `systemd-resolved` or RouteWard are refused when the profile is loaded or replaced.
- A profile with a non-empty list is refused by older daemons (the field is unknown to them); an empty list is omitted and stays compatible.

**Linux limits**:
- The exemption works per user id, in `nftables` (sets `dns_server_uids` and `dns_server_block_uids`). A server running as `root` or `nobody`, or sharing its user id with another running process, is **not** exempt: RouteWard logs a warning once and leaves it redirected.
- Reading `/proc/<pid>/exe` of other users' processes needs `CAP_SYS_PTRACE`, which the shipped systemd unit grants. Without it a DNS server of another user is not recognised.
- In IPv6 guard mode (no IPv6 NAT), raw IPv6 port `53` is dropped, so an exempt server cannot recurse over IPv6 either.
- A Block rule on Linux acts on the whole user id: write it with `processPatterns` only (no port or address condition).
- A server that opens its sockets as `root` and only then drops privileges keeps the sockets it opened before the switch under uid 0: those sockets are not exempt.
- A DNS server started after a scan can still receive Fake-IP answers for up to `dns.dnsServerProcessScanIntervalMs` (5 s by default) until the next rescan recognises it.

**Windows limits**:
- Only the System32 `dns.exe` is exempt by default. The process list is rescanned every `dns.dnsServerProcessScanIntervalMs` (5 s) and at every profile reload; a restarted `dns.exe` is also recognised at once from its first socket event.

## 13. Connections Opened Before Start Keep Their Route

**Symptom**:
After `routeward ctl start`, an application that was already connected (a browser tab, a download, a chat client) keeps its old route: it is not proxied, and a `Block` rule does not cut it.

**Cause**:
Known limitation: RouteWard only steers **new** connections. On Windows, WinDivert sees the `SYN` of a new connection; on Linux, `nftables` redirects new connections only. A connection that was already established keeps its original route, including bypassing `Block` rules, until the application reconnects. RouteWard does not reset existing connections.

**Behavior**:
At engine start on Windows, RouteWard logs one `INFO` line such as `N connections opened before start are not intercepted until they reconnect (chrome.exe x12, ...); restart these apps`. It counts the established TCP connections whose process now matches a `Proxy`, `Chain` or `Block` rule. The scan is read-only and runs once, away from the packet path.

**Fix**:
Restart the listed applications (or reload the page or reconnect the session) so that their new connections go through RouteWard.

## 14. Beginner Quick Fixes (App Blocked, Website Ignored, or Local Printer Unreachable)

- **Internet stops while RouteWard is minimized to the tray**: RouteWard displays a native Windows warning notification when the upstream proxy stops responding and the kill-switch protects your real IP. Right-click the colored tray icon and choose **Pause for 15 minutes** (or open RouteWard and switch to another proxy using **Make Primary**).
- **A specific app or website stopped working**: Click **App not working?** on Home in Simple mode to allow that app or website directly in one click.
- **A website exclusion rule seems ignored**: Check the **Where does a website go?** bar in **My apps and sites**. If a broader rule overrides it, RouteWard flags the rule with a 1-click **Move first** button.
- **Home router (`192.168.x.x`), file share or Wi-Fi printer cannot be reached**: Check the **Router and printers (local network)** pack in **My apps and sites**: it says **Already active** when the local network rule supplied by RouteWard is in place, otherwise tick it. It also covers Windows file sharing, whose traffic comes from the system and not from an identifiable program. For a single device, use **Allow this address** in **Activity > Blocked**.

## 15. "Exit" Keeps Protecting in the Background

RouteWard normally runs through its Windows service, which starts at boot. Closing the window only hides it in the system tray (a one-time notice explains it). Choosing **Exit** in the tray menu closes the app, but **protection keeps running in the background through the service**, so your apps stay protected and the kill-switch stays active.

To really stop protection:

- [ ] Open RouteWard (or right-click the tray icon).
- [ ] Click **Pause** (for a set time, resumes by itself, even after a reboot), or turn protection off.
- [ ] Then choose **Exit** if you also want to close the app.

If you are already locked out, go back to section 0. From a terminal, `routeward ctl pause --seconds 900` pauses protection for 15 minutes.

RouteWard starts with the tray icon at sign-in (minimized, no window). Protection is remembered: if it was on, it comes back on after a reboot.

An upgrade keeps protection on when it was on before: after installing a new version, RouteWard turns protection back on by itself.

## 16. What Is Blocked, Why, and How to Unblock It

Open **Activity**, then the **Blocked** tab. Every connection RouteWard stopped is listed, grouped by app and then by site, with the reason in plain words, the rule that applied, the last time it happened, and how many times. On **Home**, **See what was blocked** next to the number of blocked connections opens this tab. In **Connections**, a badge next to the app name says when its latest connections were blocked, partly blocked, or sent directly although the app is set to the proxy: the choice shown on the right is the setting of the app, not what happened.

**Unblock something**

- [ ] Open **Activity**, then **Blocked**.
- [ ] Find the app or site, then click **Unblock**.
- [ ] Choose how long it lasts: **15 minutes**, **1 hour** or **Always**.
- [ ] Pick one of the offered choices. If you already set that app or site to Blocked in Simple mode, the first choice changes that rule in place.
- [ ] Read the summary (the rules that change and the predicted result), then click **Apply**.
- [ ] Changed your mind? Click **Undo** in the message that appears right after.

RouteWard never turns the safety cutoff (kill switch) off for you. When the cutoff is what blocked an app because the proxy is down, the choices are to test the proxy, open its settings, pause protection for 15 minutes, or let that one app go out directly. The last one shows a red warning: the app then connects without the proxy, so your real address is visible. Blocks that are normal (the fast web protocol QUIC, an app's private name lookup, a program RouteWard could not identify) only get an explanation, because there is nothing to fix.

**Known limit.** Some traffic is dropped by the system or by the Linux firewall before RouteWard can tell which app sent it. That traffic cannot appear as a row. It is only counted in the information line at the bottom of the Blocked tab.

**Read the logs**

- [ ] Open **Settings**, then **Technical diagnostics**, then **Event Logs** (or click **See logs** on a blocked item or on a connection in Activity).
- [ ] Type words in **Search**, pick the part of RouteWard, the period and the level.
- [ ] **See logs** from a connection opens the logs already limited to that connection, 30 seconds before and after it.
- [ ] The **Source** list switches between the live log and the log files of previous days (kept for 14 days).
- [ ] Click **Load more** to read older lines of a file.

From a terminal: `routeward ctl logs`, `routeward ctl blocked` and `routeward ctl diagnose` show the same information.

**Run a check-up**

- [ ] Open **Settings**, **Technical diagnostics**, then **Check-up** (or click **Run a check-up** in the Blocked tab).
- [ ] Click **Run the check-up**. Each finding explains the problem in plain words and offers a button when RouteWard can help.

**Export a diagnostic file**

- [ ] In the **Check-up** tab, click **Export a diagnostic file**.
- [ ] Choose how many days of logs, and whether to include recent connections and your settings.
- [ ] Tick **Hide website names** if you do not want to show which sites were visited. Without it, the file lists them.
- [ ] Click **Prepare the file**, check the list of parts and their sizes, then click **Download the file**.

The file is built on your computer and saved by your browser window. RouteWard sends it nowhere. Passwords and tokens are never included, the proxy login name is replaced by `[user]`, and the proxy address is kept so the person helping you can see it. From a terminal: `routeward ctl export-diagnostics --output file.json` (add `--mask-domains` to hide site names).
