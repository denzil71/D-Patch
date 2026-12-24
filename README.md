# D-Patch

A macOS app that checks the software on this Mac against CVEs from the NVD (National Vulnerability Database) and lists the ones that affect it, with the update that fixes each one where there is one. Tick the updates you want and click **Update** to install them.

**Website and download:** https://d-patch.dmtech.org.uk

## Features

### Scanning
- **Inventory** — Homebrew formulae and casks, apps in `/Applications`, `/Applications/Utilities` and `~/Applications` (including Mac App Store apps), and macOS itself.
- **CVE source** — the NVD 2.0 API: every CVE published in the last 30–365 days (90 by default, set in **Settings › Databases**), shown at the CVSS severity levels ticked in **Settings › Display** (Critical and High by default; Medium and Low optional). The score is NVD's own when it has analysed the CVE, otherwise CISA's or the vendor's. That matters: NVD's analysis backlog means most new CVEs — including Apple's fixes on the day they ship — have only those scores for weeks, and D-Patch before 0.6.1 missed them. CVEs no one has scored yet are listed as **Unscored**, whatever levels are ticked. Downloads are cached in `~/Library/Application Support/D-Patch/nvd-cache.json` (tens of MB for 90 days), so later scans fetch only what is new or changed, and changing the levels needs no new download.
- **Release lines** — vendors often list one fix per release line, all "affected below" (macOS below 15.8.3, below 26.7.3, below 27.2.1). D-Patch reads each as covering only its own line, so an up-to-date older line isn't flagged as needing the newest release.
- **More databases** — each CVE found is also looked up in the databases ticked in **Settings › Databases**, and the list shows which ones it appears in:
  - **CISA Known Exploited Vulnerabilities (KEV)** — on by default. Marks CVEs that are being exploited in the wild (with whether they're used by ransomware). D-Patch downloads CISA's public list (refreshed every 12 hours), so nothing about the Mac is sent.
  - **OSV.dev** — optional. Google's open-source vulnerability database, which also gives each CVE's GitHub Advisory (GHSA) ID.
  - **ENISA EU Vulnerability Database (EUVD)** — optional. The EU's database, with its EUVD ID.
  - **Exploit likelihood (EPSS)** — on by default. FIRST's [Exploit Prediction Scoring System](https://www.first.org/epss/) gives each CVE the probability it's exploited in the next 30 days. Each CVE's details show it ("26% chance of being exploited in the next 30 days, higher than 97% of CVEs"), and CVEs at 10% or more get an orange **EPSS** marker and join **Needs attention**. D-Patch downloads FIRST's daily file of every CVE's score (about 3 MB, at most once a day, as `epss.csv.gz`), so nothing about the Mac is sent. Very new CVEs may not be scored yet. Turn it off in **Settings › Databases**.

  OSV.dev and EUVD are sent the IDs of the CVEs found on the Mac (nothing else), and their answers are kept for a day in `sources-cache.json`. NVD is always used, because it supplies the affected versions that matching relies on.
- **Matching** — CVE product names (from NVD CPE configurations and the CNA's affected-product data) are matched to installed items, and the installed version must fall inside an affected range or be one of the versions a vendor lists as affected. To avoid false matches:
  - An app's CVE must come from its own vendor (from its bundle ID, or a vendor named like the app), so 1Password for Safari isn't matched against Apple's Safari, and a plugin named "whatsapp" isn't WhatsApp. Other platforms' editions (VLC for Android) are skipped.
  - When a CVE lists several vendors' versions of a formula, the vendor named in Homebrew's homepage wins (Google's brotli, not a Go port).
  - Products versioned by year (2026.3.15) aren't compared with a version like 12.4, and git commits aren't read as versions.
- **Components bundled inside apps** — many apps ship their own copy of a framework with CVEs of its own, which the app's version doesn't show. D-Patch reads each framework's own version from inside the app and checks it too:
  - **Chromium in Electron apps** (Slack, Discord, VS Code…): the Electron version comes from `Electron Framework.framework`, and the Chromium in it from Electron's public release list (`releases.electronjs.org`, downloaded at most once a day). Electron fixes its newest three release lines. The newest follows Google's Chromium versions, so Chrome's CVEs are matched by version. The two older lines get Chrome's fixes copied in without a new Chromium version or the CVEs being named, so there a CVE counts only if Electron has released an update on that line since it was published ("very likely fixed in Electron 44.13.3"); the newest release on such a line has none. A line Electron no longer supports gets every Chrome CVE since. Chrome CVEs for Android, Windows, iOS, Linux and ChromeOS are skipped.
  - **Chromium in CEF apps** (the Chromium Embedded Framework), matched by the Chromium version in the framework's own version string.
  - **Sparkle**, the update framework, matched against its own CVEs.

  An app's Chromium CVEs can number dozens, so the list shows them as one row per app (**Chromium in Discord: 8 CVEs, 2 exploited**); click it for each CVE. The fix is always an update of the app itself, by whichever route the app gets its updates; the details say what bundles the framework and how sure the match is. Turn it off with **Settings › Databases › Components bundled inside apps**.
- **Fixes** — for each CVE, D-Patch looks for an update that moves the item out of every affected range:
  - Homebrew formula or cask → `brew upgrade` (the latest versions come from Homebrew's online lists, so a stale local `brew update` doesn't hide a fix)
  - App installed outside Homebrew that has a cask → `brew install --cask --force`
  - Mac App Store app → its App Store page opens, to finish the update there (an App Store update can't be scripted)
  - App installed from its developer's website that updates itself with [Sparkle](https://sparkle-project.org) → D-Patch reads the app's own update feed (`SUFeedURL` in its Info.plist) for the newest release on the default channel that runs on this macOS, and offers it as **from developer**, with its release notes. The update opens the app: choose **Check for Updates** in its app menu to finish. This is preferred to replacing the app with a Homebrew cask. Only the developer's public feed is fetched (HTTPS only, at most once a day, cached in `vendor-feeds.json`), and only for apps with a CVE. Turn it off in **Settings › Databases**.
  - macOS, Safari and other Apple software → `softwareupdate --install`

  A formula or cask that Homebrew has **disabled** (e.g. postgresql@14, unsupported since November 2026) gets no Homebrew fix, even when Homebrew's list shows a newer version, because `brew upgrade` won't install it; its CVEs say why and suggest the replacement Homebrew names, if any.

  CVEs without such an update are still listed, marked **No fix yet**, with the fixed version where the vendor names one. They can't be ticked; scan again later. To leave them out of the list and the scan notification, turn off **Settings › Display › Show CVEs with no fix yet** (on by default); the list header then says how many are hidden.

### Window
A sidebar beside the Overview, or beside the CVE list and details, in the style of Mail (design by Robin, "A2"):

- **Overview** — the home screen. A headline (e.g. "1 critical vulnerability on this Mac", "2 updates available" or "Nothing to update yet") and what it adds up to, with **Update N Items…** for every available update and **Scan Now**. Below it:
  - **Needs attention** — up to five critical, exploited or likely-to-be-exploited CVEs, each with its fix or No fix yet; click one to see it.
  - **Ready to update** — each available update with what it upgrades, the CVEs it fixes and their highest severity; tick the ones you want (or **Select All**) and click **Update N Items**.
  - **By severity** — how many CVEs at each level; click one to list them.
  - **Scanning** — when the daily scan runs and which databases are checked, with a link to Settings.

  A banner at the top shows any macOS update Apple Software Update offers.
- **Dock icon** — a badge with the number of CVEs listed, while D-Patch is open. Turn it off in **Settings › Display**.
- **Sidebar** — the Overview, then the views, each with its count:
  - **Needs attention** — CVEs scored Critical, plus any on CISA's Known Exploited Vulnerabilities list or with at least a 10% EPSS chance of being exploited.
  - **All CVEs**.
  - **Fixable now** — CVEs an available update fixes.
  - **Exploited** — CVEs on CISA's exploited list.

  Below them, every affected package under **Homebrew** (formulae and casks) and **Applications** (apps and macOS), each with a dot for its highest severity, its number of CVEs, and a blue arrow when an update is available. The last scan is at the bottom (a warning sign there lists any problems the scan had). ⌘1–⌘5 switch between the Overview and the views.
- **List** — the CVEs in the chosen view under **Fixable now** and **No fix yet**. Each row shows the affected software (or, on a package's page, the CVE ID), **KEV** if it's being exploited, its severity, and the update that fixes it (e.g. **↑ 8.6.0 in Homebrew**) or **No fix yet**. A CVE that affects several items (openssl@3 and openssl@4) is listed once. A package's page has a header with its version, source and its own **Update…** button. When Apple Software Update offers a macOS update, a banner at the top says so, with **Open Software Update** (a new major version is marked **Major upgrade**).
- **Details** — click a CVE to see it: its severity and databases (**NVD**, **OSV**, **EUVD**, **Exploited**), how to fix it for each affected item with **Include in update**, its description, CVSS vector, publication date, the databases listing it (with links, GitHub Advisory and EUVD IDs, and CISA's note for exploited CVEs) and references. **Open in NVD** and **⋯** (Copy CVE ID, Copy Update Command) are at the top. ⌘-click or ⇧-click selects several: up to five show as cards, more as counts by severity, fix status and software, with **Include N Fixable in Update**, **Copy CVE IDs** and **Open in NVD**.
- **Selecting and ticking are separate.** Selecting a CVE only shows it. Tick the box on a row (or **Include in update**, or **Select all fixable**) to choose its *update*: ticking one update covers every CVE it fixes. The bar at the foot of the list says how many updates are ticked, with **Deselect All**; ticked updates stay ticked when you change view or filter.
- **Sort and Filter** (toolbar) — sort by severity, package, date published or exploit likelihood (known exploited first, then by EPSS; remembered between launches); show only some severity levels; filter by fix source (Homebrew, App Store, Apple Software Update, App developer or No fix yet); hide CVEs whose only fix is a new major macOS version. Search by CVE ID, app or keyword.
- **Update** (toolbar, the list's bar, a package's page or the Overview) — opens the Update sheet: each update with what it upgrades, where it comes from and the CVEs it fixes, each with its own tick box so you can drop one; **What happens**, the steps in plain English with any warnings (apps to quit, administrator password, restart, major macOS upgrade); **Scan again when updates finish** (on by default); and the script itself, folded away under **Script**, with **Copy**. **Update N Items** runs it in a terminal inside the sheet, so you can follow the output and answer Homebrew's questions and password prompts (**Stop…** interrupts it). When it finishes, the sheet says whether every update applied or lists the ones that failed, then scans again and says whether the CVEs the updates targeted are gone; **Save Log…** and **Copy Output** keep the output. App Store apps open in the App Store to finish there. **Save Script…** saves the same steps as a bash script to run later (it asks before changing anything; `-y` skips the prompt). Run scripts are kept in `~/Library/Application Support/D-Patch/runs`.

### Security audit
**Audit This Mac…** (in the sidebar under This Mac, and at the top of the Overview), **D-Patch › Audit This Mac's Security…** (⇧⌘A), or the Overview's **This Mac** card checks how the Mac is set up and recommends what to change. It runs only when you ask, never by itself, and it's read-only: it changes nothing and asks for no password. The only thing it sends is the names of software products to endoflife.date.

**Security settings:** FileVault, the firewall and stealth mode, Gatekeeper, System Integrity Protection, automatic security updates and XProtect, the screen lock, automatic login, the guest account, Remote Login, Screen Sharing and File Sharing (by testing whether their ports are open, since the settings themselves need a password to read), administrator accounts, and apps that accept network connections.

**Software health:** software past its end of life (Homebrew's Python, Node, PostgreSQL, Ruby, PHP, Go, OpenSSL and others, and macOS itself, from [endoflife.date](https://endoflife.date)); Homebrew formulae and casks that are deprecated or disabled; apps that aren't notarized, split into not signed, signed but not notarized, and not confirmed (Gatekeeper doesn't always say when it's off); apps built on an Electron release line that no longer gets security fixes; Intel-only apps that need Rosetta; and LaunchAgents and LaunchDaemons whose program is missing or unsigned.

**Post-quantum readiness:** whether SSH prefers a post-quantum key exchange (such as `mlkem768x25519-sha256`) after `~/.ssh/config` is applied; SSH keys that are DSA or RSA under 3072 bits (read from the `.pub` files only); whether Homebrew's OpenSSL lists ML-KEM; and whether macOS uses post-quantum TLS (X25519MLKEM768, from macOS 26) without the `AllowPQTLSFallback` compatibility setting.

Results are grouped as **Recommended**, **Worth considering**, **For your information**, **Couldn't check** and **Passed**. Each one that needs action explains why it matters and **how to fix it**: numbered steps, an **Open …** button that goes to the right System Settings pane, and, where there is one, the Terminal command with **Copy**. Each shows how D-Patch checked (the command and what it returned) and the matching rule in the [macOS Security Compliance Project](https://github.com/usnistgov/macos_security). After making a change, **Check Again** confirms it without running the whole audit. **Ignore This Recommendation** moves one you've decided to leave to an **Ignored** section, and leaves it out of the counts in this audit and later ones (**Stop Ignoring** undoes it). **Save Report…** saves the whole audit as a Markdown file, with every result's steps, commands and evidence, to keep or share. The last audit is kept in `~/Library/Application Support/D-Patch/audit.json`; `D-Patch --audit` runs it from the command line.

### Network
A network admin (at home, in a school or a small office) can see the scan and audit results of the Macs on the same network, without walking to each one. It's **admin only**: a list of a Mac's unpatched CVEs is exactly what an attacker on the network would want, so a Mac shares only with the admin keys enrolled on it, over an encrypted connection, and someone using D-Patch on that Mac can't see the others. The design is in [docs/plans/network.md](docs/plans/network.md).

- **Becoming an admin:** **Settings › Network › Become a Network Admin** makes an admin key, kept in your login Keychain.
- **Adding a Mac:** on the admin's copy, **Add a Mac…** shows a code (the admin key's fingerprint, e.g. `K7QM-3XWD-P9RT-H2VC`). On the Mac to add, **Share This Mac with an Admin…** lists admins with Add a Mac open; pick one and type its code, which proves it's the right admin. The admin then checks that Mac's own code and clicks **Add Mac**. Sharing asks for that Mac's **administrator password**, so a standard user can't switch it off or enrol their own key.
- **Many Macs at once (MDM):** on the admin's copy, **Export Configuration Profile…** saves a `.mobileconfig` with the admin key. Deliver it with your MDM (Jamf, Kandji, Mosyle and so on); it sets the managed preference `NetworkAdminKeys` in `com.damonmatthews.dpatch` (a list of `Name` and `PublicKey`, base64). A Mac with the profile is shared with those admins with no pairing and no password, and Settings › Network shows them as **Set by your organisation**. Once D-Patch has been opened on it (which installs the sharing agent), it appears on the admin's copy under **Found on the network** with **Add**. Only a value installed by a profile counts: one written with `defaults write` is ignored.
- **Seeing results:** each Mac appears under **Network** in the sidebar with its fixable, critical and exploited counts and its top audit recommendation. **Open Results** shows its full CVE list and audit in a window, **read-only**: nothing on that Mac can be scanned, updated or changed from here.
- **On a shared Mac:** the Overview says who it's shared with, and **Settings › Network › Stop Sharing…** (with the administrator password) ends it. A LaunchAgent (`~/Library/LaunchAgents/com.damonmatthews.dpatch.share.plist`, running `D-Patch --serve`) answers the admin while you're logged in; at the login window the Mac shows as not on the network. Which admins it's shared with is kept in `/Library/Application Support/D-Patch/sharing.plist`.

Macs find each other with Bonjour, and nothing goes through a server or the internet. Each admin and Mac pair works out a key only they can (X25519), used as the pre-shared key for TLS with the forward-secret `ECDHE-PSK-CHACHA20-POLY1305` suite. macOS asks once for permission to use the local network. A Mac is shared with at most three admin keys. Limits: the Macs must be on the same network (Bonjour doesn't cross subnets or VPNs), and a Mac's own user could in principle send its admin made-up results, though they still can't see other Macs.

### History
**This Mac › History** shows how this Mac has done over time: a chart of open CVEs (and critical ones) by day, how many were fixed in the last 30 days and how quickly (the median days from first found to fixed), the CVEs fixed most recently with how long each was open, and the ones open longest. Each CVE's details say when it was first seen, and the Overview shows "Fixed in the last 30 days: N, typically within N days". **Save as CSV…** exports every CVE's first-seen and fixed dates, for a spreadsheet or an auditor.

Every scan, in the app or scheduled, updates `history.json` in D-Patch's folder; nothing leaves the Mac. A CVE counts as fixed only when its app was updated (a new version) or removed: one that drops out of the scan for another reason (its publication date moved outside the scan's range, or the severity levels changed) is recorded as no longer listed, and isn't counted. History starts with the first scan by 1.7; records closed more than two years ago are dropped.

### Automatic scan
**Settings › Scanning** schedules a daily scan at a chosen time through a LaunchAgent (`~/Library/LaunchAgents/com.damonmatthews.dpatch.autoscan.plist`) that runs `D-Patch --scan --notify`. It runs even when the app is closed. It can notify you when a scan finds CVEs the previous scan didn't (**Notify me when › A scan finds something new**), and when a CVE that had no fix gets one (**Notify me when › A fix becomes available**); both are on by default. A scan that finds nothing new stays quiet. Output goes to `~/Library/Application Support/D-Patch/autoscan.log`. The schedule can only be set from a copy of the app that's been moved out of the disk image (e.g. into Applications): macOS runs a quarantined app opened from the disk image or Downloads from a temporary location, and kills scheduled launches of it.

### Updates
D-Patch updates itself with [Sparkle](https://sparkle-project.org). Once a day it reads its update feed (`https://denzil71.github.io/D-Patch/appcast.xml`) and, if there's a newer version, shows what's new with **Install Update**, **Skip This Version** or **Remind Me Later**. Before installing, it checks that the download is signed with D-Patch's update key and the same Developer ID, then replaces the app and relaunches it. Nothing about your Mac is sent. **Settings › Updates** turns the daily check off, or has updates download and install by themselves; **D-Patch › Check for Updates…** checks any time. Updates aren't checked while demo data is loaded, and need D-Patch to be in Applications (or another folder you can write to), not run from the disk image. Versions up to 1.4.0 only link to the release page: install 1.5.0 by hand once, and it updates itself from then on.

### NVD API key
Without a key the NVD allows 5 requests per 30 seconds. A free key ([request one](https://nvd.nist.gov/developers/request-an-api-key)) entered in **Settings › Databases** raises that to 50.

## Building

### What you need

- **macOS 14 or later on a Mac with Apple silicon.** D-Patch is built for Apple silicon only; Intel Macs aren't supported.
- **Xcode**, free from the Mac App Store. The Command Line Tools alone aren't enough: the HighlightSwift package used for the Patch sheet's script highlighting needs SwiftUI macro plugins (`@Entry`, `#Preview`) that only Xcode includes. When Xcode asks which platforms to install, **macOS** is all you need. It takes about 10–12 GB once installed, and the install needs more free space than that while it unpacks.

You don't need an Apple Developer account, because the app is signed ad hoc. You don't need Homebrew to build either. The first build downloads HighlightSwift, SwiftTerm (the terminal in the Update sheet; it needs Xcode 26 or later) and Sparkle from GitHub, so it needs an internet connection.

After installing Xcode, make it the active toolchain and accept its licence (both ask for your password), then let it finish setting up:

```bash
sudo xcode-select --switch /Applications/Xcode.app
sudo xcodebuild -license accept
xcodebuild -runFirstLaunch
```

Check it's active. Both commands should print a result without an error:

```bash
xcode-select -p    # should be /Applications/Xcode.app/Contents/Developer
swift --version    # should be 5.9 or later
```

Known to work with Xcode 27.2 (Swift 6.4.2) and, on GitHub Actions, Xcode 26.6.

### Build

```bash
git clone https://github.com/denzil71/D-Patch.git
cd D-Patch
./build.sh            # builds build/D-Patch.app for Apple silicon
./build.sh --install  # also copies it to /Applications
./build.sh --dmg      # also packages dist/D-Patch-<version>.dmg
```

Builds are signed ad hoc unless `SIGN_IDENTITY` names a Developer ID, which also turns on the hardened runtime. With `--dmg`, the app and the DMG are then notarized and stapled if notarytool credentials are set, either a keychain profile or an App Store Connect API key:

```bash
xcrun notarytool store-credentials dpatch-notary   # once; asks for your Apple ID or API key
SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" NOTARY_PROFILE=dpatch-notary ./build.sh --dmg
# or: NOTARY_KEY_PATH=AuthKey_XXXX.p8 NOTARY_KEY_ID=XXXX NOTARY_ISSUER_ID=<uuid>
```

The first build takes a minute or so, because it compiles for each architecture.

### If the build fails

- **`plugin for module 'SwiftUIMacros' not found`** or **`plugin for module 'PreviewsMacros' not found`** (with `external macro implementation type ... could not be found`) — the Command Line Tools are the active toolchain, not Xcode. Install Xcode, then run `sudo xcode-select --switch /Applications/Xcode.app`. Check with `xcode-select -p`.
- **`xcrun: error: invalid active developer path`, or `No developer tools were found`** — the active developer folder is missing, for example because Xcode was moved or deleted. Run `sudo xcode-select --switch /Applications/Xcode.app` (or wherever Xcode is).
- **`this SDK is not supported by the compiler`, or `failed to build module`** — the compiler and the macOS SDK don't match, which usually happens after a macOS update. Update Xcode in the App Store, then delete the build folder with `rm -rf .build build` and build again.
- **`package ... is using Swift tools version 5.9.0 but the installed version is ...`** — Xcode is too old. Update it in the App Store.
- **`You have not agreed to the Xcode license agreements`** — run `sudo xcodebuild -license accept`.
- **An error about cloning or fetching `HighlightSwift` or `SwiftTerm`** — the first build couldn't download it from GitHub. Check your internet connection and build again.
- **`compiled module was created by a different version of the compiler`, or `PCH was compiled with module cache path`** — the build folder is left over from other tools or another location. Delete it with `rm -rf .build build`, then build again.
- **`Permission denied` running `./build.sh`** — run `chmod +x build.sh`, or `bash build.sh`.
- **`Permission denied` with `--install`** — writing to `/Applications` needs an administrator account. Copy `build/D-Patch.app` there in Finder, which asks for a password.

### Tests, formatting and lint

```bash
./test.sh              # unit tests (Swift Testing)
Scripts/lint.sh        # checks formatting (swift-format) and lint (SwiftLint)
Scripts/lint.sh --fix  # reformats the code first, then checks
```

Formatting follows `.swift-format`; lint rules are in `.swiftlint.yml`. `swift format` comes with the Swift toolchain; SwiftLint is optional locally (`brew install swiftlint`) and is skipped with a note if it isn't installed. SwiftLint warnings are reported but only errors fail.

GitHub Actions (`.github/workflows/ci.yml`) runs the format check and lint on Linux (the `swift:6.2` image with SwiftLint's Linux build), and the tests and a build on macOS, on every push and pull request, and keeps the built app as a downloadable artifact for 7 days.

### Releasing

1. In a pull request, bump `VERSION` and `BUILD_NUMBER` at the top of `build.sh`, and merge it.
2. Tag the merged commit on `main` and push the tag. The tag's message becomes the top of the release notes:

   ```bash
   git switch main && git pull
   git tag -a v0.4.2 -m "Short summary of what's new"
   git push origin v0.4.2
   ```

GitHub Actions (`.github/workflows/release.yml`) then checks the tag matches `VERSION` in `build.sh`, runs the tests, builds the DMG and publishes the release. Its notes are the tag's message, GitHub's list of merged pull requests, then the install instructions from `.github/release-footer.md` with the DMG's SHA-256. Only tags of the form `vX.Y.Z` trigger a release, plus beta tags: `vX.Y.Z-beta.N` (for `VERSION="X.Y.Z"`) publishes `D-Patch-X.Y.Z-beta.N.dmg` as a GitHub pre-release and leaves it out of the appcast, so only people given the link install it. Bump `BUILD_NUMBER` before the final `vX.Y.Z`, so Sparkle offers it to the beta testers.

Releases are signed ad hoc until the repository has these Actions secrets, then they're signed with the Developer ID, notarized and stapled, and the notes use `.github/release-footer-notarized.md` instead:

- `DEVELOPER_ID_P12` — the Developer ID Application certificate with its private key, exported from Keychain Access as a .p12 and base64-encoded (`base64 -i cert.p12 | pbcopy`)
- `DEVELOPER_ID_P12_PASSWORD` — the password set when exporting it
- `NOTARY_KEY_P8`, `NOTARY_KEY_ID`, `NOTARY_ISSUER_ID` — an App Store Connect API key (Users and Access › Integrations › Team Keys, Developer access): the .p8 file's contents, its key ID and the issuer ID
- `SPARKLE_ED_PRIVATE_KEY` — the private key that signs updates for Sparkle, exported from the Keychain with `.build/artifacts/sparkle/Sparkle/bin/generate_keys --account dpatch -x <file>`. Its public key is `SUPublicEDKey` in `build.sh`. Keep a backup: without it, installed copies can't be sent updates

A notarized release is then signed for Sparkle and added to the appcast, `appcast.xml` on the `gh-pages` branch (served by GitHub Pages), by `Scripts/appcast.py`. The appcast entry shows the tag's message.

### Running without the window

Command-line scan, without the window:

```bash
build/D-Patch.app/Contents/MacOS/DPatch --scan
```

Patch script for every finding of the last scan (`--no-confirm` drops the prompt and rescans at the end):

```bash
build/D-Patch.app/Contents/MacOS/DPatch --script > patch.sh
```

Set `DPATCH_HOME` to keep the cache and results somewhere other than `~/Library/Application Support/D-Patch`. `--serve` is what the network sharing agent runs; it serves the saved results to this Mac's admins until sharing is turned off.

### Demo data

To exercise the UI without waiting for a scan, or when this Mac has no matching CVEs:

```bash
Scripts/demo.sh
```

It builds the app if needed, writes dummy CVEs and software to `build/demo`, scans them and opens D-Patch. Use `--scan-only` to stop before opening the app, or `--build` to rebuild first. The app reads the fixtures from `--fixtures` (or `DPATCH_FIXTURES`) and keeps its results under `--home` (or `DPATCH_HOME`). Without a home, demo data uses `~/Library/Application Support/D-Patch/Demo`, so it never replaces your real scan results. **Update** runs a harmless simulation in the Update sheet while demo data is loaded (progress bars and a y/N question), so the run terminal can be tried without installing anything. The security audit uses built-in made-up answers in demo mode, covering every check, so it reads nothing from your Mac. The Network section lists three made-up Macs (one not on the network), and Open Results shows the demo results as theirs.

## Licence

D-Patch is licensed under the [PolyForm Small Business License 1.0.0](LICENSE). In short:

- **Free** for personal, non-commercial use, and for any organisation with fewer than 100 employees and contractors and under US$1 million in revenue last year (adjusted for inflation since 2019).
- **Larger organisations** need a commercial licence. Open an [issue](https://github.com/denzil71/D-Patch/issues) or contact the author.

This is a source-available licence, not an open-source one. The full terms are in [LICENSE](LICENSE). D-Patch includes open-source code ([Sparkle](https://github.com/sparkle-project/Sparkle), [SwiftTerm](https://github.com/migueldeicaza/SwiftTerm), [HighlightSwift](https://github.com/appstefan/HighlightSwift) and [highlight.js](https://github.com/highlightjs/highlight.js)) under their own licences, which are in the app at `Contents/Resources/ThirdPartyNotices.txt`.

### Use at your own risk

D-Patch reports what it finds and, when you ask it to, runs updates with administrator rights (`sudo`). Updates can change or break other software, and a scan or audit can miss a vulnerability or report one that doesn't apply. Check what it's about to do, and keep a backup. D-Patch comes as is, without any warranty, and the authors aren't liable for any damage or loss from using it (see "No Liability" in [LICENSE](LICENSE)).
