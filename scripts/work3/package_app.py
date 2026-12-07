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
        rel = path.relative_to(base)
        in_toolchain = rel.parts[:1] == ("Toolchain",)
        # ldid -s / ldid -S 只认 MH_EXECUTE / MH_DYLIB / MH_BUNDLE：
        # .o、.d、.a（!<arch> magic）会让整包签名报 Unsupported Mach-O type。
        # 但 Toolchain/ 里的 .a 是设备端链接真正要用的输入（libclang_rt.*.a、
        # Swift 静态运行库、crtbegin），删了它们设备上的每一次链接都会失败；
        # 整包 ldid -s 失败已经是可容忍的（下面继续逐文件签名），所以只清理
        # Toolchain 之外的构建中间产物。
        if path.suffix in (".o", ".d", ".a", ".bc", ".ll"):
            if in_toolchain and path.suffix in (".a", ".o"):
                continue
            path.unlink()
            removed += 1
            continue
        # 同理：Toolchain 里的 MH_OBJECT / 存根库不能删（同上）。
        if in_toolchain:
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
    # Theos 的 makefile 直接 exec 了这些脚本（`#!/usr/bin/env perl`、`#!/bin/sh`），
    # 而 iOS 上既没有 /usr/bin/env 也没有 /bin/sh —— 内核 execve 会直接 ENOENT，
    # 表现是 `.x`（Logos）工程在第一条 logos.pl 规则上失败、打包阶段 fakeroot.sh 失败。
    # 这里把调用点改成 `$(DYLIX_PERL) … / $(DYLIX_SHELL) …`：两个变量由引擎在
    # make 命令行/环境里给出（指向 Toolchain 内的真 perl / bash）。
    # 变量为空时展开成 " path"，行为退回原样，不会更糟。
    PATCH = (
        ("$(THEOS_BIN_PATH)/logos.pl", "$(DYLIX_PERL) $(THEOS_BIN_PATH)/logos.pl"),
        ("$(THEOS_BIN_PATH)/gen-commands.pl", "$(DYLIX_PERL) $(THEOS_BIN_PATH)/gen-commands.pl"),
        ("$(THEOS_BIN_PATH)/swift-bootstrapper.pl", "$(DYLIX_PERL) $(THEOS_BIN_PATH)/swift-bootstrapper.pl"),
        ("$(THEOS_BIN_PATH)/fakeroot.sh", "$(DYLIX_SHELL) $(THEOS_BIN_PATH)/fakeroot.sh"),
        ("$(THEOS_BIN_PATH)/convert_xml_plist.sh", "$(DYLIX_SHELL) $(THEOS_BIN_PATH)/convert_xml_plist.sh"),
        ("$(THEOS_BIN_PATH)/package_version.sh", "$(DYLIX_SHELL) $(THEOS_BIN_PATH)/package_version.sh"),
    )
    patched = 0
    for rel in ("theos-full", "theos", "theos-root/theos"):
        mk = app / "Toolchain" / rel / "makefiles"
        if not mk.is_dir():
            continue
        for f in mk.rglob("*.mk"):
            try:
                text = f.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            out = []
            changed = False
            for line in text.splitlines(keepends=True):
                # 只改「真的要执行脚本」的行。
                #  - `ifneq ($(firstword …), $(THEOS_BIN_PATH)/gen-commands.pl)` 是字符串
                #    比较，改了会让 rules.mk 反复给自己加前缀；
                #  - TARGET_CC/CXX/SWIFTC 那三行是 gen-commands 的记录包装，只在
                #    `make commands` 时启用，改不改都不影响编译，保持原样最安全。
                if ("firstword" in line or "TARGET_CC =" in line or "TARGET_CXX =" in line
                        or "TARGET_SWIFTC =" in line
                        or ("$(shell" in line and "package_version.sh" not in line)):
                    out.append(line)
                    continue
                new = line
                for old, rep in PATCH:
                    if rep in new:
                        continue
                    new = new.replace(old, rep)
                if new != line:
                    changed = True
                out.append(new)
            if changed:
                f.write_text("".join(out), encoding="utf-8")
                patched += 1
    print("patched theos makefiles (interpreter prefixes): %d" % patched)

    helper_perl = app / "Toolchain/helpers/perl"
    if not helper_perl.exists():
        perl = app / "Toolchain/theos-root/usr/bin/perl"
        if perl.exists():
            try:
                os.symlink("../theos-root/usr/bin/perl", helper_perl)
            except OSError:
                pass
    # helpers/bash：make 的 $(SHELL)。以前只补 perl，bash 缺失时 make 会在第一条
    # recipe 上 "not found"，看起来像 Makefile 写错。按 ios-tools → theos-root 顺序补链接。
    helper_bash = app / "Toolchain/helpers/bash"
    if not helper_bash.exists():
        for rel, up in (("ios-tools/usr/bin/bash", "../ios-tools/usr/bin/bash"),
                        ("theos-root/usr/bin/bash", "../theos-root/usr/bin/bash")):
            target = app / "Toolchain" / rel
            if target.exists():
                try:
                    os.symlink(up, helper_bash)
                except OSError:
                    pass
                break
        if not helper_bash.exists():
            print("warn: 工具链里没有 bash（helpers/ ios-tools/ theos-root/）—— 设备上 make 无法执行 recipe")

    # 1) Info.plist 先改再签名。
    #    以前是「签名全部 Mach-O → 改 Info.plist → 重新 ldid -S 主可执行文件」，
    #    那次重签会把主二进制的签名区扩容/重写，而 ldid 的签名与 ct_bypass 的
    #    CoreTrust 伪装签名是两种东西：重签等于把前面对主二进制做的 ct_bypass
    #    抹掉，装到设备上就会在启动阶段被内核直接拒掉（表现为秒退、无崩溃日志）。
    #    改成先写完 plist 再签名，全流程只签一次。
    info_path = app / "Info.plist"
    if not info_path.is_file():
        raise SystemExit("missing %s" % info_path)
    info = plistlib.loads(info_path.read_bytes())
    info["TSPreAppliedExploitType"] = 2
    info["CFBundleShortVersionString"] = args.version
    info["CFBundleVersion"] = str(args.build)
    if info.get("CFBundleIdentifier") not in (None, args.bundle_id):
        print("warn: Info.plist CFBundleIdentifier=%s 与 --bundle-id=%s 不一致（保留 plist 值）"
              % (info.get("CFBundleIdentifier"), args.bundle_id))
    info_path.write_bytes(plistlib.dumps(info))
    print("info.plist: TSPreAppliedExploitType=2, version=%s (%s)" % (args.version, args.build))

    # 2) strip every existing signature (TrollStore's ldid -s expands the blob)
    subprocess.run([sys.executable, str(ROOT / "scripts/strip_macho_signatures.py"), str(app)], check=True)

    # 3) sign every Mach-O with the platform entitlements.
    #    整包 `ldid -s` 只是顺手生成 _CodeSignature/CodeResources；包里只要
    #    有一个 ldid 不认的 Mach-O（静态库/调试对象等），它就以
    #    “Unsupported Mach-O type” 整体失败。设备真正需要的是每个 Mach-O
    #    自身的签名，所以整包签名失败不再中止打包。
    ent = ROOT / "Dylix.entitlements"
    bundle_sign = subprocess.run([ldid, "-s", str(app)], capture_output=True, text=True)
    if bundle_sign.returncode != 0:
        print("warn: ldid -s 整包签名失败（继续逐文件签名）：%s" % (bundle_sign.stderr or bundle_sign.stdout).strip())
    targets = []
    skipped_types = 0
    for q in sorted(app.rglob("*")):
        if not q.is_file() or q.is_symlink() or not is_macho(q):
            continue
        # 只有 MH_EXECUTE / MH_DYLIB / MH_BUNDLE 才能被 ldid / ct_bypass 签名。
        # Toolchain 里的 .o（MH_OBJECT）、SDK 存根库等留着给链接器用，不签名。
        filetype = macho_filetype(q)
        if filetype is not None and filetype not in SIGNABLE_FILETYPES:
            skipped_types += 1
            continue
        targets.append(q)
    print("mach-o targets: %d (skip non-signable: %d)" % (len(targets), skipped_types), flush=True)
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

    # 4) 签名后不要再用 ldid 重签主二进制：
    #    c原子链是 ldid → ct_bypass。ldid 重签会把整块 LC_CODE_SIGNATURE
    #    重建成普通 ad-hoc 签名，覆盖掉 ct_bypass 写入的 CoreTrust 伪装签名，
    #    设备上安装后在启动阶段就被拒（秒退、无崩溃栈）。版本号在第 1 步已经
    #    写入 Info.plist，这里不再改任何文件。
    print("sign order: ldid -S → ct_bypass（不再二次 ldid 重签）")

    # 5) 自检 + IPA
    info_after = plistlib.loads(info_path.read_bytes())
    if info_after.get("TSPreAppliedExploitType") != 2 or info_after.get("CFBundleShortVersionString") != args.version:
        raise SystemExit("Info.plist 版本/TrollStore 标记没有生效")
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
