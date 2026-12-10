#!/usr/bin/env python3
"""Adds a release to D-Patch's Sparkle appcast, creating the appcast if it doesn't exist yet.

Usage: Scripts/appcast.py APPCAST VERSION BUILD DMG_URL LENGTH SIGNATURE NOTES_FILE MIN_MACOS

The newest release goes first. A release already in the appcast (same build number) is replaced,
so re-running a release doesn't list it twice. NOTES_FILE is Markdown, shown in Sparkle's window.
"""

import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

REPO = "https://github.com/denzil71/D-Patch"

HEADER = """<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle">
  <channel>
    <title>D-Patch</title>
    <link>{repo}</link>
    <description>D-Patch updates</description>
    <language>en</language>
""".format(repo=REPO)

FOOTER = """  </channel>
</rss>
"""


def item(version, build, url, length, signature, notes, min_macos):
    date = datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S +0000")
    # CDATA can't contain "]]>"; split it across two sections if the notes ever do.
    notes = notes.replace("]]>", "]]]]><![CDATA[>")
    return f"""    <item>
      <title>D-Patch {escape(version)}</title>
      <pubDate>{date}</pubDate>
      <sparkle:version>{escape(build)}</sparkle:version>
      <sparkle:shortVersionString>{escape(version)}</sparkle:shortVersionString>
      <sparkle:minimumSystemVersion>{escape(min_macos)}</sparkle:minimumSystemVersion>
      <sparkle:fullReleaseNotesLink>{REPO}/releases/tag/v{escape(version)}</sparkle:fullReleaseNotesLink>
      <description sparkle:format="markdown"><![CDATA[{notes}]]></description>
      <enclosure url={quoteattr(url)} length={quoteattr(length)} type="application/octet-stream" sparkle:edSignature={quoteattr(signature)}/>
    </item>
"""


def existing_items(text, build):
    """The appcast's items, minus any for `build`."""
    items = re.findall(r"    <item>\n.*?    </item>\n", text, flags=re.S)
    return [i for i in items if f"<sparkle:version>{escape(build)}</sparkle:version>" not in i]


def main(argv):
    if len(argv) != 9:
        sys.exit(__doc__)
    appcast, version, build, url, length, signature, notes_file, min_macos = argv[1:]
    path = Path(appcast)
    old = path.read_text(encoding="utf-8") if path.exists() else ""
    notes = Path(notes_file).read_text(encoding="utf-8").strip()
    items = [item(version, build, url, length, signature, notes, min_macos)] + existing_items(old, build)
    path.write_text(HEADER + "".join(items) + FOOTER, encoding="utf-8")


if __name__ == "__main__":
    main(sys.argv)
