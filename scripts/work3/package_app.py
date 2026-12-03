#!/usr/bin/env python3
"""work3: package a built Dylix.app into a TrollStore-ready unsigned IPA.

The toolchain lives inside the app bundle, so every nested Mach-O must carry
the platform entitlements (exec from a data container is refused by iOS) and a
CoreTrust bypass signature. This mirrors the proven Workbench2 pipeline:
  1. purge Mach-O types ldid cannot sign, thin fat archives
  2. truncate existing LC_CODE_SIGNATURE (codesign --remove-signature fails on
     ldid-signed files and leaves TrollStore's ldid hitting an assertion)
  3. ldid -s <app>; ldid -S entitlements for every Mach-O; ct_bypass each one
  4. TSPreAppliedExploitType=2 so TrollStore only unpacks

Usage:
  python3 scripts/work3/package_app.py --app <Dylix.app> --ldid <ldid> --ct-bypass <ct_bypass>
"""
import argparse
import os
import pathlib
import plistlib
import shutil
import subprocess
import sys
import time
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
SIGNABLE_FILETYPES = {2, 6, 8}  # MH_EXECUTE / MH_DYLIB / MH_BUNDLE


def macho_filetype(path):
    try:
        with open(path, "rb") as handle:
            head = handle.read(16)
    except OSError:
        return None
    if len(head) < 16:
        return None
    if head[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        return int.from_bytes(head[12:16], "little")
    if head[:4] in (b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce"):
        return int.from_bytes(head[12:16], "big")
    return None


def is_macho(path):
    try:
        with open(path, "rb") as handle:
            magic = handle.read(4)
    except OSError:
        return False
    return magic in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca")


def fat_archive(path):
    try:
        with open(path, "rb") as handle:
            head = handle.read(8)
            if len(head) < 8:
                return False
            magic = int.from_bytes(head[:4], "big")
            if magic not in (0xCAFEBABE, 0xBEBAFECA):
                return False
            count = int.from_bytes(head[4:8], "big")
            if not 0 < count <= 64:
                return False
            offset = int.from_bytes(head[16:20], "big")
            handle.seek(offset)
            slice_magic = handle.read(4)
    except OSError:
        return False
    return slice_magic not in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe",
                               b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce")


def purge(base):
    removed = 0
    for path in sorted(base.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        # ldid -s / ldid -S 只认 MH_EXECUTE / MH_DYLIB / MH_BUNDLE：
        # .o、.d、.a（!<arch> magic）会让整包签名报 Unsupported Mach-O type。
        if path.suffix in (".o", ".d", ".a", ".bc", ".ll"):
            path.unlink()
            removed += 1
            continue
        filetype = macho_filetype(path)
        if filetype is not None and filetype not in SIGNABLE_FILETYPES:
            path.unlink()
            removed += 1
    for d in sorted(base.rglob("*.dSYM"), reverse=True):
        if d.is_dir():
            shutil.rmtree(d, ignore_errors=True)
            removed += 1
    print("purge unsignable: %d" % removed)


def defat(base):
    thinned = dropped = 0
    for path in base.rglob("*"):
        if not path.is_file() or path.is_symlink() or not fat_archive(path):
            continue
        temp = path.with_name(path.name + ".thin")
        result = subprocess.run(["xcrun", "lipo", "-thin", "arm64", str(path), "-output", str(temp)],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if result.returncode == 0 and temp.exists():
            os.replace(temp, path)
            thinned += 1
        else:
            temp.unlink(missing_ok=True)
            path.unlink(missing_ok=True)
            dropped += 1
    print("fat archives: thinned=%d dropped=%d" % (thinned, dropped))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--app", required=True)
    parser.add_argument("--ldid", required=True)
    parser.add_argument("--ct-bypass", required=True)
    parser.add_argument("--version", default="1.0.0")
    parser.add_argument("--build", default="1")
    parser.add_argument("--bundle-id", default="com.HuQing.Workbench")
    parser.add_argument("--output", default="")
    args = parser.parse_args()

    app = pathlib.Path(args.app).resolve()
    ldid = args.ldid
    ctb = args.ct_bypass
    start = time.time()

    purge(app)
    defat(app)

    # Theos rules.mk requires the vendor submodule markers
    for rel in ("theos-full", "theos", "theos-root/theos"):
        src = app / "Toolchain" / rel
        if not (src / "makefiles/common.mk").is_file():
            continue
        for sub in ("include", "lib"):
            d = src / "vendor" / sub
            d.mkdir(parents=True, exist_ok=True)
            mark = d / ".git"
            if not mark.exists():
                mark.write_text("")

    for rel in ("helpers", "theos-full/bin", "theos-root/usr/bin", "ollvm/bin",
                "reverse/bin", "bin-lld", "ios-tools/usr/bin", "swift-toolchain/usr/bin"):
        d = app / "Toolchain" / rel
        if not d.is_dir():
            continue
        for f in d.iterdir():
            if f.is_file() and not f.is_symlink():
                os.chmod(f, 0o755)
    helper_perl = app / "Toolchain/helpers/perl"
    if not helper_perl.exists():
        perl = app / "Toolchain/theos-root/usr/bin/perl"
        if perl.exists():
            try:
                os.symlink("../theos-root/usr/bin/perl", helper_perl)
            except OSError:
                pass

    # 1) strip every existing signature (TrollStore's ldid -s expands the blob)
    subprocess.run([sys.executable, str(ROOT / "scripts/strip_macho_signatures.py"), str(app)], check=True)

    # 2) sign every Mach-O with the platform entitlements.
    #    整包 `ldid -s` 只是顺手生成 _CodeSignature/CodeResources；包里只要
    #    有一个 ldid 不认的 Mach-O（静态库/调试对象等），它就以
    #    “Unsupported Mach-O type” 整体失败。设备真正需要的是每个 Mach-O
    #    自身的签名，所以整包签名失败不再中止打包。
    ent = ROOT / "Dylix.entitlements"
    bundle_sign = subprocess.run([ldid, "-s", str(app)], capture_output=True, text=True)
    if bundle_sign.returncode != 0:
        print("warn: ldid -s 整包签名失败（继续逐文件签名）：%s" % (bundle_sign.stderr or bundle_sign.stdout).strip())
    targets = [q for q in sorted(app.rglob("*"))
               if q.is_file() and not q.is_symlink() and is_macho(q)]
    print("mach-o targets: %d" % len(targets), flush=True)
    sign_failures = []
    for q in targets:
        r = subprocess.run([ldid, "-S" + str(ent), str(q)], capture_output=True, text=True)
        if r.returncode != 0:
            # SDK usr/lib 里的 ld64 桩库（libLLVM/libllvm-*.dylib）是给链接器
            # 看的 MH_OBJECT/存根，ldid 与 ct_bypass 都不认；它们不会被 dyld
            # 加载，保留原样即可。
            if "/sdks/" in str(q):
                print("warn: SDK 存根跳过签名：%s" % q.relative_to(app))
            else:
                sign_failures.append(q)
                print("!! ldid 签名失败：%s：%s" % (q.relative_to(app), (r.stderr or r.stdout).strip()))
    if sign_failures:
        print("warn: %d 个 Mach-O 签名失败（继续 ct_bypass）" % len(sign_failures))

    # 3) CoreTrust bypass
    fails = []
    for i, q in enumerate(targets):
        result = subprocess.run([ctb, "-i", str(q), "-r"], capture_output=True, text=True)
        if result.returncode != 0:
            if "/sdks/" in str(q):
                continue
            fails.append(q)
            print("!! ct_bypass failed: %s" % q.relative_to(app))
        if (i + 1) % 200 == 0:
            print("ct_bypass %d/%d" % (i + 1, len(targets)), flush=True)
    if fails:
        raise SystemExit("ct_bypass failed on %d files" % len(fails))

    # 4) TrollStore fast path + version metadata
    info_path = app / "Info.plist"
    info = plistlib.loads(info_path.read_bytes())
    info["TSPreAppliedExploitType"] = 2
    info["CFBundleShortVersionString"] = args.version
    info["CFBundleVersion"] = str(args.build)
    info_path.write_bytes(plistlib.dumps(info))
    print("info.plist: TSPreAppliedExploitType=2, version=%s (%s)" % (args.version, args.build))

    # 5) re-sign the main bundle after mutating Info.plist
    subprocess.run([ldid, "-S" + str(ent), str(app / "Workbench")], check=True)

    # 6) IPA
    out = args.output or str(ROOT / "build" / f"Workbench-{args.version}-build{args.build}-work3-unsigned.ipa")
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as archive:
        for path in app.rglob("*"):
            # 跟随符号链接，否则 clang++ / helpers/perl 之类的软链会从 IPA 里消失。
            if path.is_file():
                archive.write(path, pathlib.Path("Payload") / app.name / path.relative_to(app))
    size = os.path.getsize(out)
    print("IPA: %s (%.1f MB) in %.1fs" % (out, size / 1048576.0, time.time() - start))


if __name__ == "__main__":
    main()
