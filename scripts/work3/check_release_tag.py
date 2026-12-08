#!/usr/bin/env python3
"""Fail a release when the tag and the IPA disagree about the version.

A tag push is the only thing that publishes; if `v1.0.1` ships an IPA whose
Info.plist says 1.0.0 (stale cache, wrong VERSION env), users cannot tell
builds apart and TrollStore shows the wrong version forever.

Usage: python3 scripts/work3/check_release_tag.py <ipa> <tag>
"""
import plistlib
import sys
import zipfile


def main():
    if len(sys.argv) != 3:
        print("usage: check_release_tag.py <ipa> <tag>")
        return 2
    ipa, tag = sys.argv[1], sys.argv[2]
    expected = tag[1:] if tag.startswith("v") else tag
    with zipfile.ZipFile(ipa) as zf:
        plists = [n for n in zf.namelist() if n.endswith(".app/Info.plist")]
        if not plists:
            print("::error::IPA 里没有 Info.plist")
            return 1
        info = plistlib.loads(zf.read(sorted(plists)[0]))
    version = info.get("CFBundleShortVersionString")
    build = info.get("CFBundleVersion")
    print("tag=%s expected=%s plist=%s build=%s" % (tag, expected, version, build))
    if version != expected:
        print("::error::tag %s 与包内 CFBundleShortVersionString %s 不一致" % (tag, version))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
