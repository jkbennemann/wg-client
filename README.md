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
- One tunnel can be set to **connect automatically**; the helper brings it up on its own,
  also with the app closed and before anyone logs in (see
  [Connecting automatically](#connecting-automatically)).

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
   the list), or delete configs. For WireGuard it shows whether each peer has a
   preshared key (which protects recorded traffic against future quantum computers);
   for a connected OpenVPN tunnel, which key exchange its control channel negotiated
   (see [OpenVPN](#openvpn)).
6. **Block Traffic Outside the Tunnel** (on by default) decides what happens to
   traffic that would bypass a full tunnel (`0.0.0.0/0` / `::/0`): connections
   opened before connecting, and sockets bound to Wi-Fi/Ethernet. On, the helper
   rejects it with pf (TCP reset, UDP port-unreachable) so apps reconnect through
   the tunnel within seconds; the local subnet, multicast, DHCP and the endpoint
   stay reachable. This applies to OpenVPN tunnels too, when the server takes over
   the default route (`redirect-gateway`, IPv4 and/or IPv6); see [OpenVPN](#openvpn).
   Off, those connections keep running outside the tunnel until they close. Either way the helper adds a default route scoped to the physical
   interface: without it, macOS drops such packets as unroutable and apps hang for
   20–30 s after connecting.
7. **Connect automatically** (in Manage Tunnels) keeps one tunnel up wherever the Mac
   is, except on networks you trust; see [Connecting automatically](#connecting-automatically).

Switching directly from one active tunnel to another performs a **make-before-break
handover**: the incoming tunnel is fully brought up on its own interface while the
outgoing one keeps carrying traffic, then routing and DNS are flipped over in one
step and the old tunnel is retired. This shrinks the connectivity gap to a routing
change (milliseconds). Established connections cannot be carried across — the two
tunnels have different servers and usually different addresses — so as the old tunnel
is retired the helper resets every TCP connection still bound to its addresses: apps
see the connection drop at once and reconnect through the new tunnel instead of hanging
until their own timeout (see [Stale connections](#stale-connections)). The same happens
on disconnect, when the active tunnel is deleted, on a switch to or from OpenVPN, and
when a tunnel process exits unexpectedly.

Supported config options: `PrivateKey`, `Address`, `DNS` (servers and search
domains), `MTU`, `ListenPort`, `PublicKey`, `PresharedKey`, `AllowedIPs`,
`Endpoint`, `PersistentKeepalive`. `PreUp`/`PostUp`/`PreDown`/`PostDown`
scripts are deliberately **not** executed (the helper runs as root) and are
ignored with a warning.

## Connecting automatically

Turn on **Connect automatically** for a tunnel in Manage Tunnels, and the helper brings it
up on its own: when it starts (at boot, before anyone logs in), when the Mac joins a
network or wakes from sleep, and again after the tunnel drops. It works with the app closed.
Whatever starts the helper's decision is an event (a network change, a wake, a drop, one of
your requests) or a timer it set itself; it never polls.

- **One tunnel.** Only one tunnel connects automatically; turning it on for one turns it
  off for the one that had it.
- **Trusted networks** keep it off: home or office, where the network itself is the one
  you trust. **Trust This Network** (in the menu, or in the tunnel's Automatic Connection
  box in Manage Tunnels) adds the network the Mac is on; the list there shows which
  network that is and whether it is trusted, and lets you rename or remove entries. On a
  trusted network the tunnel is not brought up, and if the helper brought it up, it is
  taken down on arrival. A tunnel you connected by hand is left alone.
- **Your actions win.** Disconnect the automatic tunnel by hand and automatic connection
  pauses until the Mac is on another network or you choose **Resume**. Waking from sleep
  does not end a pause (a Mac also wakes on its own, for Power Nap). Connect another
  tunnel by hand, and nothing automatic happens while it is up; once you disconnect it, the
  automatic tunnel comes back (unless the network is trusted). Any of your requests (connect,
  disconnect, rename, delete) and **Pause** stop an automatic connection that is under way,
  so they never wait for it; if one still finishes after a Pause, it is taken down again.
- **Failures.** When connecting fails or the tunnel drops, the helper tries again after
  5 s, then 15 s, 30 s, 1, 2 and 5 minutes, and keeps trying every 5 minutes; a new network
  or a wake starts again at once. It stops trying when retrying cannot help: the server
  rejected the credentials, the config is wrong (also when OpenVPN refuses an option or
  cannot load a certificate or key), or the helper's installation is broken. Resume,
  editing the tunnel or connecting it by hand starts it again. Offline, it waits. A wake
  starts the backoff afresh.
- **Not for tunnels that ask for credentials.** An OpenVPN tunnel that needs anything
  typed when connecting (a password, a passphrase, a challenge) cannot connect
  automatically: nobody is there to type it, and the helper cannot read what the app keeps
  in your login keychain. Credentials embedded in the config (`<auth-user-pass>` with
  username and password) work.
- The menu shows one status line while it is on (connected automatically, paused, off on
  a trusted network, retrying, stopped), with Resume, Pause or Trust This Network where
  they apply. The log has a line for every automatic connect and disconnect and why.

**How a network is recognised.** A root daemon cannot read Wi-Fi names (that needs
Location permission, which only an app you approve can have), so the helper recognises a
network by its routers: the IPv4 default gateway's address with its hardware (MAC) address
from the ARP table, and the IPv6 router's link-local address with its hardware address from
the neighbor table (`ndp`), as far as the network has them. A dual-stack network is one
network whichever family comes up first; another router address or hardware address in the
same family makes it another network. A router missing from the tables is nudged with one
empty UDP packet and looked up again, up to three times. A network whose routers show no
hardware address (a point-to-point link, some tethering) cannot be trusted. The suggested
name is the network's DHCP domain and the router's address, such as
`fritz.box (192.168.178.1)`; rename it as you like.

**When the hardware address cannot be read**, the helper never takes that for "trusted":

- On a router address that belongs to a trusted network, it looks again three times, 5 s
  apart, and then connects. If lookups keep switching between finding the router and not,
  the helper takes the tunnel down on that network at most three times; after that the
  tunnel stays up there until the Mac is on another network or you resume.
- A pause is only ended by a network known to be another one. If the helper cannot tell
  (the same router address, a hardware address not read on one side), the pause stays: the
  helper does not reconnect against your Disconnect on doubt. This means the tunnel can
  stay off on another network that happens to use the same router address (192.168.1.1 is
  common) until you choose Resume.

**Caveats.**

- Trusting a network is a convenience, not a security measure. Anyone on a network can
  make a router answer with the address and hardware address of one you trust (both are
  visible to every device on that network), and the tunnel then stays off there.
- Behind a sign-in page (hotel, train or café Wi-Fi), a full tunnel cannot connect until
  you have signed in, and the sign-in page cannot load while the tunnel holds the traffic.
  Disconnect the tunnel (which pauses automatic connection on that network), sign in,
  then connect again or choose Resume.
- The pause and the retry state live in the helper's state directory under `/var/run`,
  which a restart of the Mac empties: after a reboot the automatic tunnel connects again.
  A pause made while the helper had never seen a network lasts until Resume.

This is covered by unit tests of the decisions (every case above), of the network
identification (sample `arp`/`ndp` output) and of the settings files. Through an
installed helper (macOS 27.2, one dual-stack home network) it has been tried for turning
it on, trusting and untrusting the network, pausing by disconnecting, and Resume; a move
between networks, a wake and a boot before login have not been tried.

## Stale connections

A TCP connection keeps the local address it was opened with. Once a tunnel is gone, the
connections opened through it still carry its address, and macOS does not tell the app:
every packet fails inside the kernel with "can't assign requested address", which TCP
treats as a temporary error and retries quietly. An idle connection, such as a WebSocket
waiting for the server, notices nothing at all. Apps hang until their own timeout, often
10–30 s (a video call freezes, a chat app shows stale state).

So whenever a tunnel goes away (disconnect, switch, delete, crash), the helper resets the
TCP connections still bound to that tunnel's interface addresses, right after its
interface is gone:

- It reads the kernel's TCP connection list (`net.inet.tcp.pcblist64`), which includes
  each connection's sequence numbers, and picks the connections whose local address is
  exactly one of the tunnel's addresses. Listening sockets and connections in TIME_WAIT
  are left alone, and so are connections bound to any other address.
- For each one it builds the reset the server would send (from the server's address and
  port, with the exact sequence number the Mac expects next; a connection still waiting
  for the server's answer to its SYN gets a reset acknowledging that SYN) and feeds it to
  the network stack through the loopback interface (`/dev/bpf` on `lo0`).
- The stack only accepts packets for addresses the Mac has. The tunnel's address left
  with its interface, so for the few milliseconds of the reset it is added to `lo0` and
  then removed again.
- When the next tunnel has the same address (switching between two tunnels that share
  it), the address is already there, on the new tunnel's interface, and only connections
  opened before the switch are reset. IPv4 accepts the reset arriving on `lo0` for it as
  it is. IPv6 does not: macOS drops packets for an address on a tunnel interface that
  arrive on any other interface (`net.inet6.ip6.check_interface`). So an IPv6 address is
  also added to `lo0` for that moment, next to the new tunnel's copy, which stays in
  place, and the `lo0` copy is removed again.
- It reads the connection list again to check, and tries once more with fresh sequence
  numbers for anything still open, within a fixed time limit, so teardown never waits
  long. A raw IPv4 socket is used as a fallback only while the address is on `lo0` alone:
  with the address on a tunnel interface it would send the packet into the tunnel.

When there was something to reset, the helper log says so in one line, such as
`Reset 14 connections bound to 10.254.0.3, fd00::3 (4 ms)`, or lists the connections it
could not reset. UDP needs none of this: sends from a vanished address fail at once, and
the helper also announces the network change, so Chromium-based apps drop their pooled
connections on their own.

What has been checked, with `scripts/dev/stale-reset-lab.sh` on macOS 27.2 (test
addresses on `lo0` and on utun interfaces the lab creates, not real tunnels): without the
reset, idle and writing connections on a vanished address hang (IPv4 and IPv6); with it,
idle, writing and still-connecting connections fail within a millisecond of the injected
reset, for IPv4 and IPv6, once the address is gone; and for IPv4 also while the address
sits on another utun; and for IPv6 in a same-address handover, with the `lo0` copy next
to the new tunnel's, which stays undisturbed.

Against real WireGuard tunnels through an installed helper
(`scripts/dev/stale-connection-test.py`, IPv4; the tunnels had no IPv6 path): before, an
idle connection was still open 15 s after a disconnect; with the reset, nine connections
(HTTPS, SSH, SMTP, IMAPS, idle and writing) failed 120–300 ms after the request, on a
disconnect, a switch to a tunnel with other addresses, and a switch to one with the same
address. OpenVPN tunnels have not been measured this way.

For development, `scripts/dev/stale-reset-lab.sh` (runs as root via sudo, touches only
test addresses) checks each part of this on the local kernel, and
`scripts/dev/stale-connection-test.py <tunnel> [--switch-to <tunnel>]` (no sudo) measures
how fast real connections through an installed helper fail on disconnect or switch, then
restores the tunnel that was active before.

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
- `verb` is capped at 4: higher levels log key material.
- At most 32 different server names (`remote`, proxies).
- `auth-user-pass` and `askpass` work without a file name (WG Client asks, see below)
  or embedded (`<auth-user-pass>`: username, then password, one per line); pointing them
  at a file is refused.

**Usernames, passwords, passphrases and challenges.** When a config needs something
entered (`auth-user-pass` without credentials, an `<auth-user-pass>` block with only a
username, an encrypted private key or bare `askpass`, a `static-challenge`), connecting
shows a sign-in prompt with a field for each. **Remember in Keychain** stores username,
password and passphrase in your login keychain (one item per tunnel, kept in step when
the tunnel is renamed or deleted), and later connects use them without asking, as long
as the tunnel's server settings are the ones they were entered for: the item records a
fingerprint of the config's servers, CA and server checks (`remote`, proxies,
`verify-x509-name`, `<ca>`, `<tls-crypt>`, …), and if those changed the prompt comes
back and says so. Importing a config under the same name or editing it deletes the
item. If the server or the key rejects saved credentials, the item is deleted and the
prompt comes back. Challenge responses (one-time codes) are never stored. A further
question the server asks after the password (OpenVPN's dynamic challenge, `CRV1`) is
shown as a second prompt.

The helper runs openvpn with its management interface on a unix socket in its
root-only state directory (`--management-query-passwords`) and answers openvpn's
questions from what was entered, held in memory only and never written to disk.
Passwords, passphrases and challenge responses are never logged; the username can
appear in the helper's log (openvpn logs the command that sends it), which is readable
by root only. Credentials embedded in the config are answered the same way, so the copy
of the config openvpn reads holds no password. Usernames, passwords, passphrases and
responses are limited to 127 bytes without control characters (tabs, line breaks):
openvpn cuts longer values off, and each goes to openvpn as one command line. openvpn asks again on reconnects (`auth-nocache`, an
expired auth token, a restart) and gets the same answers. After an update or restart
of the helper while connected, those answers are gone: if openvpn asks again then, the
tunnel is disconnected (with a line in the log) instead of waiting.

DNS servers and search domains the server pushes (`dhcp-option DNS`/`DOMAIN` or
`dns`) are applied like a WireGuard `DNS =` line and kept across network changes.
When the server limits its DNS server to some domains (`dns server N resolve-domains
…`), that is applied as split DNS: a supplemental resolver (an entity of the helper's
own in the SystemConfiguration dynamic store, like OpenVPN's own macOS script uses)
sends only lookups in those domains to the VPN's server, everything else stays with
your network's resolvers, and the pushed search domains are added to your network's.
Of several `dns server` entries the first macOS can use as plain DNS is taken (not DNS
over TLS/HTTPS, required DNSSEC or a port other than 53). That the resolver takes
effect this way was checked on macOS 27.2 with `scripts/dev/split-dns-lab.sh`; split
DNS has not been tried against a live OpenVPN server.

**Servers are looked up when connecting.** The helper resolves every `remote` (and
proxy) host name before starting openvpn, all at once and for at most 4 seconds, and
gives openvpn the addresses instead (up to 4 per name and 48 in all, in order, or one
`<connection>` block per address; `udp4`/`tcp6` and the like keep only their family).
A name that does not resolve in time is left to openvpn. With **Block Traffic Outside
the Tunnel** on and a server that takes over the default route, exactly those
addresses, plus the one openvpn is connected to, stay reachable outside the tunnel:
every server a config lists is let through by address. So openvpn can reconnect
(after a network change or `ping-restart`) to any of its servers without needing DNS,
which the rules block on the physical network. The same holds with the setting off,
where openvpn's own lookups of a server during a reconnect would otherwise go into the
tunnel that is down. A server whose address changes is picked up on the next connect;
`remote-random` now picks among addresses, and `remote-random-hostname` is applied
once, when connecting. A tunnel connected by an older helper is left without rules
until it is reconnected. A server left to openvpn by name cannot be reconnected to while
the rules block DNS. Blocking for OpenVPN is covered by unit tests of the rules and
addresses only; it has not been tried against a live full-tunnel OpenVPN server.
Connecting waits up to 20 s for the server; the log (**View Log**) has OpenVPN's
own output.

**Key exchange.** For a connected OpenVPN tunnel, Manage Tunnels shows which key exchange
the control channel negotiated (it agrees the keys for all traffic) and says whether it is
a post-quantum hybrid, such as `X25519MLKEM768`, which protects recorded traffic against
future quantum computers, or classic, such as `x25519`. The bundled OpenVPN (OpenSSL 3.5)
uses the hybrid by default when the server supports it. OpenVPN has no query for this; it
prints a `Control Channel:` line at each handshake and renegotiation, which the helper reads
from openvpn's management interface (its real-time log), the latest one winning. OpenVPN
prints that line only at `verb 2` or higher; below, the key exchange shows as not reported. A switch from or to an OpenVPN tunnel stops the old tunnel first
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

- Helper log: **View Log** in the menu-bar menu or the ••• menu in Manage Tunnels, where
  **Copy** and **Save As…** take the text shown (to attach to a bug report, say). The
  file, `/var/log/wg-client-helper.log`, is readable by root only (it can hold OpenVPN
  usernames), so reading it directly needs `sudo`; it includes wireguard-go and openvpn
  output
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

Each teardown also reads the kernel's TCP connection list once to find connections to
reset (see [Stale connections](#stale-connections)); when there are some on an address
that is gone, two short `ifconfig` calls add and remove it on `lo0`.

The helper logs a per-phase timing breakdown for every activation to
`/var/log/wg-client-helper.log` (look for the `↳` lines), so remaining
latency can be attributed precisely.

The UI reacts immediately to interaction: activate/deactivate show an
"Activating…/Deactivating…" state at once, and add/remove/rename update the tunnel
list optimistically before the helper round-trip completes.

## Known limitations

- Connections left on a tunnel's address are reset when the tunnel goes away (see
  [Stale connections](#stale-connections)) by injecting packets on `lo0`. If a content
  filter or other network extension drops those, the log lists the connections still
  open, and they hang until the app times them out (often 10–30 s).
- When openvpn reconnects on its own and gets a different address, connections on the
  old address are not reset; they hang until the app times them out.
- Connecting automatically recognises networks by their router, not by Wi-Fi name, and
  cannot be used for OpenVPN tunnels that ask for credentials when connecting (see
  [Connecting automatically](#connecting-automatically)).
- OpenVPN: only one `dns server` entry is used, so a server that sends different
  domains to different DNS servers gets the first usable one for its domains. Smart
  cards and hardware tokens (PKCS#11), `management-external-key` and proxy credentials
  are not supported, and usernames, passwords and passphrases are limited to 127 bytes
  (OpenVPN's own limit) without control characters.
