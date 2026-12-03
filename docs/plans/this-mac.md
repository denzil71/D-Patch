# Plan: "This Mac" — a security audit for D-Patch

Status: planned, not started (December 2026).

## Goal

D-Patch answers "does my software have known holes?". This extension also answers "is this Mac set up securely?", to the same standard as the A2 redesign (by [Robin](https://github.com/rk295)): specific, explained and actionable.

## Principles

- **Read-only.** D-Patch reports and explains. It opens the right System Settings pane, but never changes a setting itself.
- **No admin rights or Full Disk Access needed.** A check that can't run without them shows **Couldn't check** and says why, rather than prompting.
- **No single score.** Each check stands on its own.
- **Show the evidence.** Every result says how D-Patch checked it (the command and what it returned), like the Databases line on a CVE.
- **Quiet unless something changes.** Notify on a change ("Gatekeeper was turned off"), not on every scan.

## Where it lives

- **Sidebar:** a new **This Mac** section with three views: **Security settings**, **Software health** and **Post-quantum**. Each shows a count of results that need attention.
- **List:** the same layout as the CVE views. Each row shows a status (**Attention**, **OK**, **Info**, **Couldn't check**), the check's name and a one-line result, e.g. "Gatekeeper: assessments are off".
- **Details:** why it matters, what to do, an **Open System Settings** button that goes to the exact pane, and "How D-Patch checked".
- **Overview:** a **This Mac** card, e.g. "1 setting needs attention · SSH is post-quantum ready".

## Checks

"Confirmed" means the method was tried on macOS 27.2 without admin rights and gave a clear answer.

### Security settings

| Check | Method | Status |
|---|---|---|
| FileVault | `fdesetup status` | Confirmed |
| Firewall, stealth mode | `socketfilterfw --getglobalstate`, `--getstealthmode` | Confirmed |
| Gatekeeper | `spctl --status` | Confirmed |
| System Integrity Protection | `csrutil status` | Confirmed |
| Automatic security updates | `com.apple.SoftwareUpdate` (`CriticalUpdateInstall`, `ConfigDataInstall`) | Confirmed |
| XProtect age | XProtect bundle version and date | Confirmed |
| Screen lock delay | `sysadminctl -screenLock status` | Confirmed |
| Remote Login, Screen Sharing, File Sharing | launchd service state | Needs a read-only method; the obvious one (`systemsetup`) needs admin |
| Auto-login, guest account, number of admins | loginwindow prefs, `dscl` | To test |
| Exposed network services | `lsof -iTCP -sTCP:LISTEN`, excluding loopback | Confirmed; shown as Info |
| Lockdown Mode, Find My | prefs | Info only; to test |

Apple and NIST's [macOS Security Compliance Project](https://github.com/usnistgov/macos_security) (the basis of the CIS benchmarks) is the reference for which checks matter and their exact commands.

### Software health

Built on the inventory D-Patch already takes.

- **End of life:** software past its vendor's support date (Python, Node, PostgreSQL…), from [endoflife.date](https://endoflife.date). Like OSV, it's labelled with what it sends: it's asked about product names, nothing else.
- **Homebrew formulae marked deprecated or disabled** (already in `brew info`).
- **Apps that aren't signed or notarized**, and Intel-only apps that need Rosetta.
- **Background items:** LaunchAgents and LaunchDaemons whose program is unsigned or missing.

### Post-quantum

- **SSH:** whether ML-KEM hybrid key exchange (e.g. `mlkem768x25519-sha256`) is offered *and preferred*, after `~/.ssh/config` is applied (`ssh -Q kex`, `ssh -G`). This is the one most worth acting on ("harvest now, decrypt later"). Confirmed.
- **SSH keys:** DSA, RSA under 3072 bits and other weak key types, read from the `.pub` files only, never private keys. Confirmed.
- **OpenSSL in Homebrew:** a version with ML-KEM and ML-DSA.
- **System TLS:** whether this macOS version uses the hybrid key exchange, plus an Info line that the system `openssl` and `curl` (LibreSSL) don't.

Each version threshold is to be confirmed against official sources when building, not taken from memory.

## Stages

Each stage is released on its own, as with the redesign.

1. **Framework and security settings.** The check model and runner (tested against recorded command output), the This Mac sidebar and list and details, Open System Settings links, and the Overview card. *Release 0.10.0.*
2. **Software health:** end of life, deprecated formulae, unsigned or Intel-only apps, background items.
3. **Post-quantum:** SSH, keys, OpenSSL, system TLS.
4. **Change notifications and polish:** notify on a setting changing for the worse, demo data covering every check, README.

## Open questions

- **Design:** mock up the This Mac views in A2's style before building, either on Robin's canvas or on a separate one shared with him.
- **Checks that need admin rights** (Remote Login is the main one): skip them, show **Couldn't check**, or allow an opt-in admin check later?
