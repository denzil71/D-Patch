# Plan: components bundled inside apps

Status: built (December 2026), for the next release.

## Why

D-Patch matches CVEs against each app's own version. Many apps also ship their own copy of a component that has CVEs of its own, and those are invisible today:

- **Electron**, which bundles Chromium and Node.js. Chromium has a steady stream of high and critical CVEs, often on CISA's KEV list. An Electron app is only as patched as the Chromium inside it, whatever the app's own version says.
- **Sparkle**, the update framework many apps use (D-Patch included). Its CVEs (for example CVE-2025-0509, before 2.6.4, and CVE-2026-47121/47122, before 2.9.2) are in the update path itself.

The fix is always the same: update the app. D-Patch already knows how (Homebrew cask, App Store, or the developer's update feed), so the new part is finding the problem.

## Principles

The same as the rest of D-Patch: nothing about the Mac is sent anywhere (data comes from public downloads, never from lookups naming what's installed); read-only until you choose to update; no accounts, no telemetry; every marker says where it came from.

## Finding the components

Read locally, from each app already in the inventory:

| Component | Where | Version key |
|---|---|---|
| Electron | `Contents/Frameworks/Electron Framework.framework/Resources/Info.plist` | `CFBundleVersion` (the Electron version, e.g. `45.8.2`) |
| Sparkle | `Contents/Frameworks/Sparkle.framework/Resources/Info.plist` | `CFBundleShortVersionString` |

Some apps build Sparkle from source, so its version can read `2.6.1-3-gec74e416` or `1.16.0 git-…`: take the leading dotted version. Each component becomes a child of its app in the inventory (`InstalledItem.bundled`), not a separate item, so it never gets an update of its own.

## Matching

### Sparkle and Electron's own CVEs

NVD lists these with ordinary version ranges (CPE `sparkle-project:sparkle`, `electronjs:electron`), so the existing matcher handles them, with the component's version in place of the app's.

### Chromium inside Electron

This is the hard part. NVD lists Chrome CVEs as "Google Chrome prior to X" (CPE `google:chrome`). Electron's public release list (`https://releases.electronjs.org/releases.json`, about 1.4 MB, every release with its `chrome` version and date) says which Chromium each Electron release contains, so the obvious rule is "bundled Chromium below X → affected". That rule is wrong for older Electron lines:

- Electron supports its latest three major lines. The newest line moves to each new Chromium patch release, so its `chrome` version tracks Google's (`45.8.2` → `156.0.8078.159`).
- The older supported lines stay on their Chromium version and get security fixes **backported** instead: `43.10.1` still says Chromium `150.0.7871.250`, while its release notes say "Backported fixes from upstream ANGLE, Chromium, Dawn, … V8 and WebRTC", without naming CVEs.

So on an older supported line, a Chrome CVE fixed in 156 may already be fixed in Electron 43. Comparing Chromium versions would flag every app on Electron 43 and 44 with every Chrome CVE since, which is the kind of false alarm D-Patch avoids.

**Proposed rule**, using only `releases.json` (downloaded at most once a day, like the KEV list):

1. **The Electron line is no longer supported** (older than the latest three majors): every Chrome CVE fixed in a Chromium version above the bundled one applies. Nothing is backported to it any more.
2. **The line is supported, and the app's Electron is the newest release on it:** no Chrome CVEs apply. Electron has shipped every fix it's going to for that line.
3. **The line is supported, but newer releases on it exist:** a Chrome CVE applies if it was published before the newest release on the line, and the bundled Chromium is below its fixed version. That's "Electron has very likely released a fix you don't have". The CVE's details say so: "Electron 45.5.0 bundles Chromium 156.0.8078.109. Chromium 156.0.8078.159 fixes this, and Electron released it in 45.8.2 on 18 December."

Rules 1 and 2 are exact. Rule 3 is an inference from dates, so it's labelled "likely" in the details, the same way vendor feeds say where their answer comes from.

**Node.js inside Electron** has the same backport problem, and fewer CVEs that matter to a desktop app. Leave it out of the first version.

## In the app

- **List:** a bundled component's CVE shows under its app, e.g. **Discord › bundled Chromium**, with the app's fix: **↑ 4.47 from the developer**, **in Homebrew** or **in the App Store**. One app update clears all its bundled CVEs.
- **Details:** a **Bundled component** line: "Electron 45.5.0, with Chromium 156.0.8078.109", and for rule 3, the "likely" note above.
- **Package page:** the app's header lists what it bundles.
- **Audit › Software health:** "Discord uses Electron 41, which no longer gets security fixes" (rule 1), even when no CVE has been matched yet. It's an end-of-life finding, like the existing ones from endoflife.date.
- **Settings › Databases:** **Check components bundled inside apps**, on by default, noting that it downloads Electron's public release list.
- **History and network:** bundled CVEs are ordinary CVEs with an affected item, so history and the admin's read-only view get them unchanged.

## Testing

- Fixtures: an app on each rule's case (unsupported line; newest on its line; behind on its line), and Sparkle versions with `git describe` suffixes.
- A recorded `releases.json` slice in the test resources, so tests don't download it.
- Demo data: one Electron app behind on its line, one Sparkle 1 app.

## Decisions

- **Rule 3's cut-off is the CVE's publication date.** Chrome's release date would be more exact but needs a second source.
- **CEF is included**: its Chromium version comes from `chromium-X` in the framework's version strings, or a version shaped like Chromium's; without either it isn't checked. Matched by version (CEF has no backport lines).
- **Chromium CVEs are grouped**: one row per app in the list, opening that app's Chromium page with each CVE. A CVE that also affects something else (Google Chrome itself) stays a row of its own.

## As built

**The three rules were replaced after the first real scan.** On a real Mac, Electron 45 (the newest line, Chromium 156) was matched against every Chrome CVE fixed in Chromium 157–159: Electron's newest line doesn't follow Google's Chromium versions either, and gets Chrome's fixes copied in like the older supported lines. So no line can be judged by version. The rule now, for Chromium inside Electron:

- **A Chrome CVE counts only if it was published after the installed Electron release came out** (its date in Electron's release list). Fixes for earlier CVEs are assumed to be in it. An Electron version missing from the list (a custom build) isn't checked.
- The details say whether a newer Electron on the same line has come out since, which very likely fixes CVEs published before it.
- The cut-off is the CVE's publication date, as decided. A CVE published a few days after Chrome shipped its fix may already be in an Electron release from between the two, so a few CVEs can be counted that are already fixed. Chrome's release date for the fixed version would be more exact, but needs Chrome's release notes as a second source.

Also:
- Chrome CVEs for other platforms ("Google Chrome on Android prior to…") are skipped, and so are those in parts of Chrome that Electron doesn't include: Omnibox, Side Panel, Chromoting, Autofill, Passwords, Bookmarks, tab strip, groups and search, Split View, Reading List, New Tab Page, Customize Chrome, Glic, Lens, Safe Browsing, the updater and Sync (named in the CVE's description, "… in Omnibox in Google Chrome …").
- The audit's **Apps on old Electron** check (Software health) recommends updating apps on a line Electron no longer supports (older than its newest three).
