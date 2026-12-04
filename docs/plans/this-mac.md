# Plan: "This Mac" — a security audit for D-Patch

Status: complete. Security settings released in 1.0.0, software health in 1.1.0, post-quantum readiness in 1.2.0, and Save Report, Ignore and demo data in 1.3.0 (December 2026).

## Goal

D-Patch answers "does my software have known holes?". This extension adds a **security audit, run when the user asks for it**, that answers "is this Mac set up securely?" with a list of **recommendations, each with instructions for carrying it out**. It's held to the same standard as the A2 redesign (by [Robin](https://github.com/rk295)): specific, explained and actionable.

## Principles

- **Read-only.** D-Patch reports and explains. It opens the right System Settings pane, but never changes a setting itself.
- **No admin rights or Full Disk Access needed.** A check that can't run without them shows **Couldn't check** and says why, rather than prompting.
- **No single score.** Each check stands on its own.
- **Show the evidence.** Every result says how D-Patch checked it (the command and what it returned), like the Databases line on a CVE.
- **On demand.** The audit runs only when asked: from **D-Patch › Audit This Mac's Security…** (⇧⌘A), the sidebar, or the Overview card. It never runs at launch or with the daily scan.

## Where it lives

- **Starting it:** **D-Patch › Audit This Mac's Security…** (⇧⌘A); **This Mac › Security audit** in the sidebar, which before the first run explains what's checked and what isn't touched, with **Run Audit**; and a **This Mac** card on the Overview with **Audit This Mac…**.
- **Results:** a list of results grouped as **Recommended**, **Worth considering**, **For your information**, **Couldn't check** and **Passed**, each tagged Settings, Software or Post-quantum.
- **Each recommendation:** what was found, why it matters, and **How to fix it**: numbered steps, an **Open System Settings** button that goes to the exact pane, and, where there is one, the Terminal command with **Copy** (saying when it asks for an administrator password). Then "How D-Patch checked" (the command and what it returned), a reference (e.g. the macOS Security Compliance Project rule), **Check Again** for just that item, and **Ignore This Recommendation**.
- **Report:** **Run Again** and **Save Report…**, so the recommendations can be kept or shared.
- **Overview:** after an audit, the card lists the top recommendations with **Show Audit**.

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

1. **Framework and security settings.** The check model and runner (tested against recorded command output), the menu item, the This Mac sidebar page with its before-the-first-run state, recommendations with instructions, Open System Settings links, Check Again, and the Overview card. *Release 0.10.0.*
2. **Software health:** end of life, deprecated formulae, unsigned or Intel-only apps, background items.
3. **Post-quantum:** SSH, keys, OpenSSL, system TLS.
4. **Report and polish:** Save Report…, Ignore This Recommendation (remembered), demo data covering every check, README.

## Decisions

- **Design** is on a separate design canvas, in A2's style: the results, the before-the-first-run and running states, and where the audit starts.
- **Checks that need admin rights** (Remote Login is the main one) show **Couldn't check**, with instructions for checking it in System Settings. D-Patch never asks for the password.
