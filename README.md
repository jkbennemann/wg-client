# WG Client for macOS

An open-source, App Store-free client for [WireGuard](https://www.wireguard.com/)
and [OpenVPN](https://openvpn.net/community/) on macOS. It lives in the menu bar,
imports standard `wg-quick` style `.conf` files and OpenVPN `.ovpn` client configs,
supports multiple tunnels, and switches between them (WireGuard to WireGuard with a
make-before-break handover).

No Apple ID or App Store access is required, and it does not depend on the
(outdated) Homebrew `wireguard-tools` or on a separately installed OpenVPN.

> WireGuard is a registered trademark of Jason A. Donenfeld. OpenVPN is a registered
> trademark of OpenVPN Inc. This is an independent, unofficial project and is **not**
> affiliated with or endorsed by WireGuard LLC or OpenVPN Inc.

## Install

```sh
brew install --cask jkbennemann/tap/wg-client
```

This taps `jkbennemann/homebrew-tap` automatically and installs `WG Client.app`
into `/Applications`. Launch it, and on first run it will offer to install its
privileged helper (one admin prompt).

To upgrade: `brew update && brew upgrade --cask wg-client`, then click **Install
Helper…** in the menu (see [Updating & uninstalling](#updating--uninstalling)). To
remove: `brew uninstall --cask wg-client` (add `--zap` to also delete stored tunnel
configs).

## How it works

```
┌────────────────────┐   unix socket    ┌──────────────────────────┐
│  Menu bar app      │ ───────────────▶ │  Privileged helper       │
│  (WireGuardClient) │  JSON requests   │  (launchd daemon, root)  │
└────────────────────┘                  │  • stores tunnel configs │
                                        │  • spawns wireguard-go   │
                                        │    or openvpn            │
                                        │  • addresses, routes, DNS│
                                        └──────────────────────────┘
```

- The **menu bar app** is a plain SwiftUI/AppKit app. It cannot create tunnels
  itself (creating `utun` interfaces requires root), so it talks to the helper.
- The **helper** is a small launchd daemon installed once via an admin prompt.
  It runs `wireguard-go` (bundled in the app), pushes the config over the
  [userspace UAPI](https://www.wireguard.com/xplatform/), assigns addresses,
  installs routes (including the `/1` split for full-tunnel configs plus a
  pinned endpoint route), and sets DNS by writing directly to the
  SystemConfiguration dynamic store — the same things `wg-quick` would do,
  implemented natively and without slow per-service `networksetup` subprocesses.
- For OpenVPN tunnels the helper runs the bundled `openvpn` (see
  [OpenVPN](#openvpn)), which sets up its own addresses and routes; the helper
  applies the DNS servers it reports the same way as for WireGuard.
- Requests to the helper are only accepted from root or the **current console
  user** (checked via `getpeereid`). Configs (private keys) are stored root-only
  in `/Library/Application Support/WGClient/tunnels`.
- One tunnel is active at a time; activating another one switches over.

## Building

Requirements: macOS 13+, Xcode Command Line Tools, Go.

```sh
./scripts/build-app.sh
```

This produces `dist/WG Client.app` (ad-hoc signed). Copy it to `/Applications`.

The two bundled programs are built from pinned sources, each by its own script that
skips the build while `dist/deps` already holds a matching binary:

- `scripts/build-wireguard-go.sh`: wireguard-go at a pinned upstream commit, with its
  `golang.org/x` dependencies raised to pinned releases (upstream's `go.mod` lags
  behind) and built with a pinned Go toolchain (`GOTOOLCHAIN` downloads it, verified
  against the Go checksum database). The Go standard library is compiled into the
  binary, so the toolchain version matters for security fixes too.
- `scripts/build-openvpn.sh`: OpenVPN linked statically against OpenSSL (LTS line),
  both from release tarballs checked against pinned SHA-256 sums. The binary links
  nothing outside macOS itself, since the helper runs it as root and it must not load
  libraries from a user-writable place such as the Homebrew prefix.

To take a security update, bump the pins at the top of the script and rebuild. To
check the Go side for known vulnerabilities:
`go run golang.org/x/vuln/cmd/govulncheck@latest -mode=binary dist/deps/wireguard-go`.

## Releasing

Releases are distributed as a notarized `WG Client.app` attached to a GitHub
Release, installed via a Homebrew Cask hosted in a separate tap repo.

**Repos**

- `jkbennemann/wg-client` — this source repo; GitHub Releases host the built app.
- `jkbennemann/homebrew-tap` — the Homebrew tap; contains `Casks/wg-client.rb`
  (a copy of this repo's `Casks/wg-client.rb`). The tap repo **must** be named
  `homebrew-tap` for `brew tap jkbennemann/tap` to resolve it. Using a generic
  `homebrew-tap` (rather than a per-app repo) lets you publish future tools from
  the same tap.

**One-time setup**

- An Apple Developer ID Application certificate installed in your login keychain.
- A notarytool credential profile:
  ```sh
  xcrun notarytool store-credentials wg-client-notary \
      --apple-id you@example.com --team-id TEAMID --password <app-specific-password>
  ```

**Cutting a release**

Releases are cut locally; there is no CI release pipeline (it would need the
Developer ID key, Apple credentials and a tap token stored as repo secrets).

1. Bump `CFBundleShortVersionString`/`CFBundleVersion` in `Resources/Info.plist`,
   and `IPC.build` in `Sources/Shared/IPC.swift` if the helper changed (see below),
   commit.
2. Build, sign, notarize, staple and zip:
   ```sh
   export CODESIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)"
   export NOTARY_PROFILE="wg-client-notary"
   scripts/package-release.sh 0.0.3
   ```
   It prints the `version` and `sha256` for the cask.
3. Put them into this repo's `Casks/wg-client.rb`, commit and push `main`.
4. Publish the zip:
   ```sh
   gh release create v0.0.3 "dist/WG-Client-0.0.3.zip" --target main --title v0.0.3 --notes-file notes.md
   ```
5. Copy the **whole** `Casks/wg-client.rb` into the tap repo and push. The tap's
   cask must match this repo's file, not just its version and checksum: stanzas
   such as `uninstall` change with the app.

`CFBundleShortVersionString`/`CFBundleVersion` in `Resources/Info.plist` change with
every release (the build script can also stamp them via `WG_VERSION`). `IPC.build` in
`Sources/Shared/IPC.swift` changes only when the helper binary does: the app compares
it with the running helper's and asks to update the helper on a mismatch, which costs
users an admin prompt.

## Usage

1. Launch the app — a network icon appears in the menu bar.
2. On first launch it offers to install the helper (one admin prompt).
3. Import tunnels via **Import Tunnel(s) from File…** (multiple `.conf` / `.ovpn`
   files at once) or the **+** button in **Manage Tunnels**.
4. Click a tunnel name in the menu to activate it; click the active one (or
   **Deactivate**) to disconnect. Activating another tunnel switches directly.
5. **Manage Tunnels** shows interface/peer details, live handshake and transfer
   stats, and lets you edit, rename (Rename… button or right-click a tunnel in
   the list), or delete configs.
6. **Block Traffic Outside the Tunnel** (on by default) decides what happens to
   traffic that would bypass a full tunnel (`0.0.0.0/0` / `::/0`): connections
   opened before connecting, and sockets bound to Wi-Fi/Ethernet. On, the helper
   rejects it with pf (TCP reset, UDP port-unreachable) so apps reconnect through
   the tunnel within seconds; the local subnet, multicast, DHCP and the endpoint
   stay reachable. Off, those connections keep running outside the tunnel until
   they close. Either way the helper adds a default route scoped to the physical
   interface: without it, macOS drops such packets as unroutable and apps hang for
   20–30 s after connecting.

Switching directly from one active tunnel to another performs a **make-before-break
handover**: the incoming tunnel is fully brought up on its own interface while the
outgoing one keeps carrying traffic, then routing and DNS are flipped over in one
step and the old tunnel is retired. This shrinks the connectivity gap to a routing
change (milliseconds). Note that existing TCP connections still reset on a switch —
the two tunnels have different source addresses and servers, so established sessions
cannot be carried across; this is inherent to switching between distinct tunnels and
is true of the official client as well.

Supported config options: `PrivateKey`, `Address`, `DNS` (servers and search
domains), `MTU`, `ListenPort`, `PublicKey`, `PresharedKey`, `AllowedIPs`,
`Endpoint`, `PersistentKeepalive`. `PreUp`/`PostUp`/`PreDown`/`PostDown`
scripts are deliberately **not** executed (the helper runs as root) and are
ignored with a warning.

## OpenVPN

`.ovpn` client configs are imported like WireGuard ones; the tunnel name is the
file name. The helper runs OpenVPN 2.7 (bundled, built from source with OpenSSL;
license texts and source locations are in the app's `Contents/Resources/licenses`).

Because the helper runs `openvpn` as root and an `.ovpn` file can name programs to
run and files to read or write, configs are checked on import and on every
connect, and `openvpn` only ever reads a copy rewritten from the vetted options:

- Certificates and keys must be **embedded** (`<ca>…</ca>`, `<cert>`, `<key>`,
  `<tls-auth>`, `<tls-crypt>`, `<tls-crypt-v2>`, `<pkcs12>`, …). Options pointing at
  other files are refused.
- Scripts and plugins (`up`, `down`, `route-up`, `script-security`, `plugin`, …),
  logging and daemon options (`log`, `status`, `daemon`, `user`, `group`,
  `management`, …) and Windows-only options are **ignored** with a warning (shown in
  Manage Tunnels), like `PostUp` in WireGuard configs. Commands that verify the
  server (`tls-verify`) are refused, since ignoring them would weaken the check.
- Unknown options are refused. `setenv opt` and `ignore-unknown-option` work as in
  OpenVPN.
- Only routed tunnels (`dev tun`) work; macOS has no TAP devices.
- `verb` is capped at 4: higher levels log key material, and the log is readable.
- Username/password login needs the credentials embedded as an `<auth-user-pass>`
  block (username, then password, one per line); there is no prompt yet.

DNS servers and search domains the server pushes (`dhcp-option DNS`/`DOMAIN` or
`dns`) are applied like a WireGuard `DNS =` line and kept across network changes.
Connecting waits up to 20 s for the server; the log (**View Log**) has OpenVPN's
own output. A switch from or to an OpenVPN tunnel stops the old tunnel first
instead of handing over.

## Updating & uninstalling

**Update:**

```sh
brew update && brew upgrade --cask wg-client
```

`brew update` refreshes the tap; without it Homebrew may not see a new release yet.
Homebrew quits the app, unloads and removes the old privileged helper, installs the
new app and reopens it (one admin prompt for the helper files). Your **tunnel configs
are preserved** (they live in `/Library/Application Support/WGClient`, which upgrades
don't touch). The menu then shows **Install Helper…**: click it and enter your
password once more.

**Uninstall (keeps tunnel configs):**

```sh
brew uninstall --cask wg-client
```

This quits the app, unloads the root LaunchDaemon (`launchctl`), and deletes the
LaunchDaemon plist and `/Library/PrivilegedHelperTools/WGClient` (one admin prompt).
No background service is left behind.

**Full removal, including stored tunnel configs (private keys), logs, and prefs:**

```sh
brew uninstall --zap --cask wg-client
```

The `--zap` additionally removes `/Library/Application Support/WGClient`,
`/var/log/wg-client-helper.log`, the runtime socket/state under `/var/run`, and the
app's user preferences.

**Manual uninstall** (for a non-Homebrew install, e.g. a locally built `.app`):

```sh
sudo sh "/Applications/WG Client.app/Contents/Resources/uninstall-helper.sh"          # keep configs
sudo sh "/Applications/WG Client.app/Contents/Resources/uninstall-helper.sh" --purge  # remove configs too
```

Then drag the app to the Trash.

## Troubleshooting

- Helper log: **View Log** in the menu-bar menu or the ••• menu in Manage Tunnels
  (or read `/var/log/wg-client-helper.log` directly; it includes wireguard-go output)
- Helper status: `sudo launchctl print system/com.github.jkbennemann.wg-client.helper`
- Live tunnel state: the active `utun` shows up in `ifconfig`; the UAPI socket
  lives at `/var/run/wireguard/<utun>.sock`
- `swift run WireGuardClient` works for UI development, but helper
  installation needs the full bundle from `scripts/build-app.sh` (the helper
  binary and `wireguard-go` are bundle resources).

### "Helper installation failed … Bootstrap failed: 5: Input/output error" (macOS 27)

macOS 27's launchd refuses to load a background service whose files carry the
quarantine flag, and Homebrew sets that flag on every app it installs. WG Client
0.0.3 and earlier copied it onto the installed helper, so after updating to macOS 27
the helper no longer starts, and installing it again from the app fails with this
error. 0.0.4 removes the flag when it installs the helper.

**Fix:** update WG Client, then install the helper again:

```sh
brew update && brew upgrade --cask wg-client
```

Then choose **Install Helper…** in the menu-bar menu.

**If you can't update right away**, remove the flag from the installed helper files
and start the helper by hand (the files are in place after any earlier install,
including the failed attempt):

```sh
sudo xattr -d com.apple.quarantine \
    /Library/LaunchDaemons/com.github.jkbennemann.wg-client.helper.plist \
    /Library/PrivilegedHelperTools/WGClient/wireguard-client-helper \
    /Library/PrivilegedHelperTools/WGClient/wireguard-go
sudo launchctl bootstrap system /Library/LaunchDaemons/com.github.jkbennemann.wg-client.helper.plist
```

To confirm this is the cause, look for launchd's refusal in the system log (in zsh,
`log` is a shell builtin, hence the full path):

```sh
/usr/bin/log show --last 15m --predicate 'process == "launchd"' | grep -i "wg-client.*quarantine"
```

It shows `Refusing to execute/trust quarantined program/file`.

## Connect/disconnect performance

Early versions shelled out to `networksetup` to set DNS, which spawns one process
per network service per operation — ~44 subprocesses on connect (≈0.7–1.5s of
pure overhead) and more on disconnect. DNS is now written directly to the
SystemConfiguration dynamic store in-process (instant), peer endpoints are
resolved once instead of twice, and the wireguard-go startup / process-teardown
waits poll at 5–10ms instead of 100ms granularity. Route installation is done
concurrently, wireguard-go is spawned first so its utun-creation latency overlaps
other setup work, and switching tunnels uses a make-before-break handover (see
Usage). Connect and disconnect are now dominated by the WireGuard handshake and
process spawn rather than system-config plumbing, close to the official client.

Subprocesses (ifconfig/route) are spawned with `posix_spawn` rather than
Foundation's `Process`, which cost ~70-80ms per spawn (dispatch sources, KVO, a
reaper thread) — and more under the daemon's scheduling — versus ~2-3ms for
`posix_spawn`. This was the single largest remaining cost once DNS was fixed:
"configure interface" alone was ~700ms across four ifconfig spawns. The daemon
also runs at the `Interactive` launchd scheduling tier so connect/disconnect isn't
subject to background QoS throttling.

The helper logs a per-phase timing breakdown for every activation to
`/var/log/wg-client-helper.log` (look for the `↳` lines), so remaining
latency can be attributed precisely.

The UI reacts immediately to interaction: activate/deactivate show an
"Activating…/Deactivating…" state at once, and add/remove/rename update the tunnel
list optimistically before the helper round-trip completes.

## Known limitations

- After switching tunnels or disconnecting, connections opened through the
  previous tunnel keep its now-gone address and hang until the app times them
  out (typically 10–30 s for WebSockets and Node apps). Chromium-based apps drop
  their pooled HTTP connections right away, since the helper announces each change.
- No on-demand activation.
- OpenVPN: **Block Traffic Outside the Tunnel** only applies to WireGuard tunnels.
  Split DNS (`dns server … resolve-domains`) is applied as ordinary DNS: the
  server's resolver answers all lookups, not just those domains. No prompts for
  passwords, challenge/response or private-key passphrases.
