# Plan: Network — an admin's view of the Macs on the local network

Status: stages 1–3 released in 1.6.0 (December 2026), after two betas: sharing and viewing (beta 1), then MDM (beta 2). Stage 4 is for later.

## Goal

A network admin (at home, in a school or a small office) can open D-Patch and see **every enrolled Mac on the local network**: its scan results (CVEs, what's fixable) and its last security audit, without walking to each Mac. Someone using D-Patch on an enrolled Mac **can't** see the other Macs.

## Principles

- **Admin only.** A Mac's results reveal exactly what an attacker on the same network would want: unpatched CVEs and weak settings. So a Mac shares only with the admin keys enrolled on it, over an encrypted connection. There's no "share with everyone" mode.
- **Read-only.** The admin sees the last scan and audit each Mac saved. There's no remote scanning, patching or changing settings, and nothing to start on the other Mac.
- **Local only.** Macs find each other with Bonjour and talk directly. Nothing goes through a server or the internet, and there's no account to sign up for.
- **Visible.** An enrolled Mac says that it's shared, and with whom, in Settings and on the Overview. Its user can see what the admin sees.
- **An admin password to change it.** Enrolling a Mac, or stopping sharing, needs that Mac's macOS administrator password, so a standard user can't switch sharing off quietly or enrol their own key.

## Words

- **Admin copy:** the copy of D-Patch the admin uses to view other Macs. It holds an **admin key**.
- **Shared Mac:** a Mac enrolled with one or more admin keys. It serves its results to those keys only.
- A Mac can be both: the admin's own Mac can also be shared with another admin.

## How it works

### Keys

- **Admin key:** a Curve25519 key pair made by the admin copy (**Settings › Network › Become a Network Admin**), kept in the admin's login Keychain. Its **fingerprint** (a short code, shown as groups of letters) identifies it.
- **Mac key:** a Curve25519 key pair made by each shared Mac when it's enrolled, kept in that Mac's Keychain.
- **Connection key:** for each admin and Mac pair, both sides derive the same key from their own private key and the other's public key (X25519, then HKDF). Only that admin and that Mac can work it out.

### Connections

- A shared Mac advertises `_dpatch._tcp` with Bonjour, giving its name and its Mac key's fingerprint only.
- The admin copy connects with **TLS 1.2 using the connection key as a pre-shared key**, with the forward-secret suite `TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256` only, so the connection is encrypted and both ends are proven before any data is sent. A copy without an enrolled admin key gets nothing. **TLS session resumption is turned off** on both ends (see Spike findings).
- The admin asks for **status** (Mac name, model, macOS version, D-Patch version, time of the last scan and audit) and then, when opened, the **scan** and **audit** results: the `results.json` and `audit.json` D-Patch already saves. They're shown with the existing CVE and audit views, read-only.

### Enrolling a Mac (pairing)

1. On the admin copy: **Settings › Network › Add a Mac…** shows the admin key's fingerprint and waits.
2. On the Mac to share: **Settings › Network › Share This Mac with an Admin…** lists admin copies found on the network. The user picks one and **types the fingerprint shown on the admin's screen**, which proves it's the right admin and not an impostor.
3. The Mac asks for its **administrator password**, writes the admin's public key to `/Library/Application Support/D-Patch/sharing.plist` (owned by root, readable by everyone, since public keys aren't secret), and makes its Mac key.
4. The admin copy shows the Mac's fingerprint to confirm, and adds it to its list.

**Stop sharing** (on the Mac, with the admin password) or **Remove** (on the admin copy) undoes it.

### Serving

- While a user is logged in, a per-user **LaunchAgent** (the D-Patch binary with `--serve`, like the scheduled scan) listens for the admin. It serves that user's latest results.
- At the login window, or when no one is logged in, the Mac shows as **offline** with the time it was last seen.
- With more than one user logged in, only the console user's agent serves.

## Where it lives

- **Admin copy:** a **Network** section in the sidebar, under This Mac, listing each Mac with its fixable, critical and exploited counts, its top audit recommendation, and when it last scanned. Selecting a Mac shows its CVE list and audit, read-only, with a banner naming the Mac. Offline Macs show their last-seen time.
- **Settings › Network:** become an admin, Add a Mac, the list of enrolled Macs with **Remove**; and on a shared Mac, who it's shared with and **Stop Sharing**.
- **Overview (shared Mac):** a line saying "Shared with <admin name>" so the Mac's user always knows.

## Stages

Each stage is released on its own.

1. **Spike.** Prove the risky parts first: TLS-PSK with Network.framework (which TLS version and cipher suite it gives; whether it's forward-secret), Bonjour and the Local Network permission prompt from a LaunchAgent, the firewall's incoming-connections prompt for a signed app, and writing `sharing.plist` with an administrator password. No release.
2. **Sharing and viewing.** Keys, pairing, the serving agent, the Network sidebar with read-only CVE and audit views, Remove and Stop Sharing, the Overview line, tests with recorded connections, README. *Release 1.6.0.*
3. **MDM.** Enrol many Macs at once: a configuration profile (`com.damonmatthews.dpatch`, key `NetworkAdminKeys`) supplies the admin public keys, so there's no pairing step. The Mac's key is then made on first launch, and the admin copy picks it up the first time it connects. *Release 1.7.0.*
   *As built:* each shared Mac also advertises its public key in its Bonjour TXT record (`pk`, checked against `fp`). The admin's copy tries each unknown Mac with that key; one that answers is shared with this admin key and is listed under **Found on the network** for the admin to **Add** (nothing is added automatically, so a device advertising a made-up Mac only gets as far as that list). Only a forced (profile-installed) `NetworkAdminKeys` counts. **Export Configuration Profile…** writes the `.mobileconfig`.
4. **Later, maybe:** a notification on the admin copy when a Mac on the network gets a new critical or exploited CVE, and a combined Save Report… for all Macs.

## Spike findings (stage 1)

Tested with a standalone signed app on macOS 27.2, in December 2026.

- **TLS 1.3 with a pre-shared key doesn't work** in Network.framework: the handshake fails (-9858). **TLS 1.2 PSK works.** With only `TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256` (0xCCAC) offered, it negotiates that suite, which is forward-secret: a key stolen later can't decrypt recorded connections. `TLS_PSK_WITH_AES_128_GCM_SHA256` (0xA8) also works but isn't forward-secret, so it isn't offered.
- **A wrong key is refused** ("bad MAC" on the server, a failed or stalled connection on the client).
- **Session resumption must be off.** With it on, a second connection from the same process to the same Mac reused the first one's TLS session even with the wrong key. Another Mac couldn't do that, but D-Patch calls `sec_protocol_options_set_tls_resumption_enabled(false)` on both ends so a key change or removal always takes effect.
- **The key derivation works:** X25519 between one side's private key and the other's public key, then HKDF-SHA256, gives both ends the same 32-byte key; a third key gives a different one.
- **Bonjour and Local Network permission work from a LaunchAgent.** The app bundle needs `NSLocalNetworkUsageDescription` and `NSBonjourServices` (`_dpatch._tcp`) in its Info.plist. macOS asks once, for the app; an unbundled command-line binary was blocked with no prompt.
- **The firewall** (on, on the test Mac) didn't get in the way, but every connection came from the same Mac. Whether it asks about incoming connections from another Mac is still to check, in stage 2, with two Macs.
- **Saving `sharing.plist` with an administrator password** works with `osascript … with administrator privileges` running `install -m 0644 -o root -g wheel`: the file ends up `root:wheel`, readable by everyone and writable only by root.

## Decisions

- **Admin key only.** No open "share with everyone" mode (decided December 2026).
- **Serving while a user is logged in,** with a per-user LaunchAgent. No system daemon.
- **Pairing in the app** with the admin's fingerprint. MDM profiles come in stage 3.
- **Up to three admin keys** per Mac, so a second admin or a backup key can be enrolled.

## Risks and limits

- **A Mac's own user can fake its results.** The Mac key is in that user's Keychain, so a determined user could serve made-up results to the admin. They still can't see other Macs, or stop the admin noticing the Mac has gone offline. Stopping that would need a system daemon holding the key, which this plan doesn't include.
- **Losing the admin key** means re-enrolling every Mac. The admin should export a backup (**Settings › Network › Export Admin Key…**, password-protected).
- **Stopping the agent** (with `launchctl`) makes a Mac look offline, not hidden: the admin sees when it was last seen.
- **The same Wi-Fi only.** Bonjour doesn't cross subnets or VPNs. Adding a Mac by address could come later.
