# Plan: components bundled inside apps

Status: planned (December 2026). Not started.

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

## Open questions

- **Rule 3's window.** Publication date is the simplest cut-off. Chrome's release date for the fixed version would be more exact, but needs a second source (Chrome's release notes). Start with publication date?
- **CEF and other Chromium embeds** (Chromium Embedded Framework, `Chromium Embedded Framework.framework`): its version maps to Chromium too, with no backport line structure. Worth adding in the same release, or later?
- **Volume.** Chrome has dozens of CVEs a month. An app on an unsupported Electron line could show 100+. Show them grouped under one row per app ("Chromium in Discord: 63 CVEs, 4 exploited") rather than one row each?
