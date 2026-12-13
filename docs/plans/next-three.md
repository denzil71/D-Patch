# Plan: exploit likelihood, history, and vendor updates

Status: December 2026. Built: EPSS (1.7.0), history (1.8.0) and vendor updates (1.9.0). Each is released on its own.

## Principles

The same as the rest of D-Patch:

- **Nothing about the Mac is sent anywhere.** Data comes from public downloads, never from lookups that name what's installed.
- **Read-only until you choose to update.**
- **No accounts, no telemetry.**
- **Show the evidence.** Every new marker says where it came from.

## 1. Exploit likelihood (EPSS) — 1.7.0

**Why:** CVSS says how bad a CVE would be, not how likely it is to be used. CISA's KEV list only marks CVEs already exploited. [EPSS](https://www.first.org/epss/) (from FIRST) scores every CVE daily with the probability it's exploited in the next 30 days, so D-Patch can say what to update first.

**Data:** the daily file `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` (about 3 MB compressed, every CVE: `cve,epss,percentile`), downloaded at most once a day and kept as `epss.csv.gz`, like the KEV list. The per-CVE API isn't used, because it would send the CVE IDs found.

**In the app:**
- Each CVE's details show **Exploit likelihood**: the probability ("12% in the next 30 days"), its percentile ("higher than 96% of CVEs") and the date.
- CVEs at or above **10%** get a **Likely to be exploited** marker in the list, and count in **Needs attention** with critical and KEV ones.
- A new sort order, **Exploit likelihood**, and the Overview's "Needs attention" puts the likeliest first.
- **Settings › CVE Databases › EPSS**, on by default, like KEV.

## 2. History — 1.8.0

**Why:** each scan replaces the last, so there's no record of how long a CVE stayed open or how quickly updates went in. Individuals find progress motivating; small organisations get asked to show they patch within N days.

**Data:** `history.json` in D-Patch's folder, updated after each scan (app or scheduled): for each CVE and affected item, when it was **first seen**, and when it **closed**. Nothing leaves the Mac. *As built:* each scan also records every item's version (`ScanResult.installed`), so a closed CVE is **updated** (the version changed), **removed** (the item's gone) or **no longer listed** (neither, e.g. it fell outside the scan's date range); only the first two count as fixed.

**In the app:**
- **This Mac › History** in the sidebar: a chart of open CVEs over time, then a list of fixed CVEs with how long each was open, and the ones open longest.
- The Overview: "Fixed this month: 12 · typically within 3 days".
- Each CVE's details: "First seen 2 December (11 days ago)".
- **Save Report…**: the history as Markdown or CSV.
- History starts from the first scan with this version (earlier scans weren't kept).

## 3. Updates from app vendors — 1.9.0

**Why:** an app installed from its vendor's website (not Homebrew or the App Store) only gets a fix in D-Patch if Homebrew happens to have a cask for it. Otherwise its CVEs say **No fix yet**, even when the vendor has shipped one.

**Data:** many Mac apps update themselves with [Sparkle](https://sparkle-project.org), and name their update feed in their Info.plist (`SUFeedURL`). D-Patch reads that feed, at most once a day per app, and finds the newest version for this Mac (no beta channels, and only versions that support this macOS). The feed is the vendor's public file, which the app itself already fetches. D-Patch sends nothing else, and fetches it with its own plain user agent.

**In the app:**
- A CVE whose fix is in the vendor's feed becomes fixable: **4.2 from the developer**.
- Updating can't be scripted, as with the App Store, so the Update sheet says "Open the app and choose Check for Updates" and **Update** opens it; for a feed with a download link, **Download** opens that page.
- **Settings › CVE Databases › App developers' update feeds**, on by default, with a note on what's fetched.
- Apps without a Sparkle feed are unchanged.
- *As built:* the developer's update is preferred to replacing the app with a Homebrew cask, because it updates the app in place. Feeds are read only for apps with a CVE.

## Decisions

- **Release order** is by size: EPSS, then history, then vendor feeds.
- **The 10% threshold** for "Likely to be exploited" is a common cut-off. In the 12 December 2026 data, 4.1% of CVEs (17,644 of 425,994) scored 10% or more.
- **History is local only.** A network admin's view of other Macs' history could follow with network stage 4.
