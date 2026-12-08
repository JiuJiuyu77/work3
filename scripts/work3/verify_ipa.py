#!/usr/bin/env python3
"""work3: verify the IPA the way TrollStore/installd will read it.

Two failure modes this catches, both invisible in the build log:

1. **lost execute bits.** The toolchain is executed out of the installed
   bundle. A zip entry without the +x bit extracts as 0644; `posix_spawn`
   then fails with EACCES and the first make recipe dies. Python's
   `zipfile.write()` records `st_mode`, but anything that re-archives the
   payload (or a cache/tar step that already dropped the bit) silently
   downgrades it. This re-reads the finished IPA instead of trusting the
   source tree.

2. **missing required entries / wrong plist.** `TSPreAppliedExploitType`,
   `CFBundleExecutable`, the Theos makefiles, logos.pl, clang, swiftc and a
   real bash must all be present, or the device build fails after install.

Usage:
  python3 scripts/work3/verify_ipa.py build/*.ipa
  python3 scripts/work3/verify_ipa.py build/*.ipa --expect-version 1.0.0
Exit: 0 ok, 1 problem.
"""
import argparse
import pathlib
import plistlib
import sys
import zipfile

# Directories whose direct children are executed on device.
EXEC_DIRS = ("Toolchain/helpers", "Toolchain/theos-full/bin",
             "Toolchain/theos-root/usr/bin", "Toolchain/theos-root/usr/lib/llvm-16/bin",
             "Toolchain/ollvm/bin", "Toolchain/reverse/bin", "Toolchain/bin-lld",
             "Toolchain/ios-tools/usr/bin", "Toolchain/swift-toolchain/usr/bin")

REQUIRED = [
    "Toolchain/theos-full/makefiles/common.mk",
    "Toolchain/theos-full/bin/logos.pl",
    "Toolchain/ollvm/bin/clang",
    "Toolchain/swift-toolchain/usr/bin/swiftc",
]
REQUIRED_ANY = [
    ("bash", ["Toolchain/helpers/bash", "Toolchain/ios-tools/usr/bin/bash"]),
    ("perl", ["Toolchain/helpers/perl", "Toolchain/theos-root/usr/bin/perl"]),
    ("ldid", ["Toolchain/theos-root/usr/bin/ldid", "Toolchain/ios-tools/usr/bin/ldid"]),
    ("dpkg-deb", ["Toolchain/theos-root/usr/bin/dpkg-deb",
                  "Toolchain/ios-tools/usr/bin/dpkg-deb"]),
    ("make", ["Toolchain/theos-root/usr/bin/make", "Toolchain/ios-tools/usr/bin/make"]),
    ("SDK", ["Toolchain/theos-full/sdks/iPhoneOS16.5.sdk/SDKSettings.plist",
             "Toolchain/theos-full/sdks/iPhoneOS17.0.sdk/SDKSettings.plist",
             "Toolchain/theos-full/sdks/iPhoneOS26.5.sdk/SDKSettings.plist"]),
]

MAX_IPA_BYTES = 2 * 1024 * 1024 * 1024


def mode_of(info: zipfile.ZipInfo):
    return (info.external_attr >> 16) & 0o7777


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("ipa")
    ap.add_argument("--expect-version", default="")
    args = ap.parse_args()

    path = pathlib.Path(args.ipa)
    if not path.is_file():
        print("::error::IPA 不存在：%s" % path)
        return 1
    size = path.stat().st_size
    print("IPA: %s (%.1f MB)" % (path.name, size / 1048576.0))
    if size >= MAX_IPA_BYTES:
        print("::error::IPA 超过 2 GiB（TrollStore 单包上限）")
        return 1

    problems = []
    with zipfile.ZipFile(path) as zf:
        infos = zf.infolist()
        names = {i.filename for i in infos}
        by_name = {i.filename: i for i in infos}

        # payload root
        roots = sorted({n.split("/")[1] for n in names
                        if n.startswith("Payload/") and len(n.split("/")) > 2})
        if len(roots) != 1:
            problems.append("IPA 里应只有一个 Payload/*.app，实际：%s" % roots)
        app = roots[0] if roots else ""
        prefix = "Payload/%s/" % app

        # Info.plist
        plist_name = prefix + "Info.plist"
        if plist_name not in by_name:
            problems.append("缺少 %s" % plist_name)
            info = {}
        else:
            try:
                info = plistlib.loads(zf.read(plist_name))
            except Exception as exc:  # noqa: BLE001 - surface as CI error
                problems.append("Info.plist 解析失败：%s" % exc)
                info = {}
        if info.get("TSPreAppliedExploitType") != 2:
            problems.append("Info.plist TSPreAppliedExploitType != 2（TrollStore 会重签，"
                            "ct_bypass 白做）")
        exe = info.get("CFBundleExecutable") or app.rsplit(".", 1)[0]
        if prefix + exe not in by_name:
            problems.append("CFBundleExecutable=%s 在包里不存在" % exe)
        version = info.get("CFBundleShortVersionString") or ""
        print("bundle=%s exe=%s version=%s build=%s" % (
            app, exe, version, info.get("CFBundleVersion")))
        if args.expect_version and version != args.expect_version:
            problems.append("Info.plist 版本 %s != 期望 %s" % (version, args.expect_version))

        # required entries
        for rel in REQUIRED:
            if prefix + rel not in by_name:
                problems.append("缺少 %s" % rel)
        for label, candidates in REQUIRED_ANY:
            if not any(prefix + c in by_name for c in candidates):
                problems.append("缺少 %s（候选：%s）" % (label, ", ".join(candidates)))

        # exec bits: required tools + every direct child of EXEC_DIRS
        # SDK 的 SDKSettings.plist 也在必需表里，但它是数据文件；把"必需条目"
        # 一律当成可执行文件会让门禁在第一次就误报（真红过一次）。
        NON_EXEC_SUFFIXES = (".plist", ".json", ".mk", ".h", ".txt", ".md")
        exec_targets = set()
        for label, candidates in REQUIRED_ANY:
            for c in candidates:
                if prefix + c in by_name:
                    if not c.endswith(NON_EXEC_SUFFIXES):
                        exec_targets.add(prefix + c)
                    break
        for rel in REQUIRED:
            if prefix + rel in by_name and rel.endswith(("clang", "swiftc", "logos.pl")):
                exec_targets.add(prefix + rel)
        for d in EXEC_DIRS:
            for n in names:
                if not n.startswith(prefix + d + "/"):
                    continue
                rest = n[len(prefix + d + "/"):]
                if "/" in rest or not rest:
                    continue
                exec_targets.add(n)

        bad_modes = []
        for n in sorted(exec_targets):
            info_i = by_name.get(n)
            if info_i is None:
                continue
            if not (mode_of(info_i) & 0o111):
                bad_modes.append((n, mode_of(info_i)))
        for n, m in bad_modes[:20]:
            problems.append("IPA 里没有可执行位（mode=%o）：%s" % (m, n))
        if len(bad_modes) > 20:
            problems.append("... 另有 %d 个文件没有可执行位" % (len(bad_modes) - 20))

        # dangling shell scripts
        scripts = [n for n in names if n.startswith(prefix + "Toolchain/")
                   and n.endswith((".sh", ".pl"))]
        print("payload entries=%d exec-targets=%d scripts=%d"
              % (len(names), len(exec_targets), len(scripts)))

    if problems:
        for p in problems:
            print("::error::%s" % p)
        print("summary: %d problem(s)" % len(problems))
        return 1
    print("summary: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
