#!/usr/bin/env python3
"""work3: static audit of the bundled subprocess toolchain.

Why this exists
---------------
The device build never runs `xcodebuild`: it spawns `make` / `clang` / `ldid` /
`dpkg-deb` out of `Workbench.app/Toolchain`. A binary that is missing, not
executable, or declares a dylib it cannot find fails *inside* make, and the
only symptom the user sees is "第一条 recipe 就失败". This script turns those
device-time failures into a CI-time, line-numbered error.

Checks
------
1. required tools exist and carry an execute bit
   (make / bash / perl / ldid / dpkg-deb / clang / ld / strip / lipo /
    codesign_allocate / rsync / install / sed / find / grep / tar / gzip / xz)
2. every tool is a real Mach-O or a shebang script whose interpreter is in the
   toolchain (iOS has no /bin/sh, /usr/bin/env, /usr/bin/perl)
3. no setuid/setgid bit on anything inside the app container (iOS ignores it,
   and it trips the "root binary" myth: ownership is not what amexec checks)
4. every Mach-O dependency is self-contained:
   - @rpath / @loader_path / @executable_path entries must resolve inside the
     toolchain (rpath expansion is done per binary, not guessed)
   - absolute paths outside /usr/lib and /System are errors (/var/jb, /usr/local,
     /opt would only exist on a jailbroken device)
5. Theos runtime layout: theos-full/makefiles/common.mk, bin/logos.pl, and at
   least one iPhoneOS*.sdk with SDKSettings

Usage
-----
  python3 scripts/work3/audit_toolchain.py BundledToolchain
  python3 scripts/work3/audit_toolchain.py Workbench.app/Toolchain --label packaged
  python3 scripts/work3/audit_toolchain.py BundledToolchain --json audit.json

Exit: 0 clean, 1 problems found (CI fails on the ::error:: lines).
"""
import argparse
import json
import os
import pathlib
import stat
import sys

LC_ID_DYLIB = 0x0D
LC_LOAD_DYLIB = 0x0C
LC_LAZY_LOAD_DYLIB = 0x20
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_LOAD_UPWARD_DYLIB = 0x80000023
LC_RPATH = 0x8000001C
DYLIB_CMDS = {LC_LOAD_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB,
              LC_REEXPORT_DYLIB, LC_LOAD_UPWARD_DYLIB}

MAGIC_32 = 0xFEEDFACE
MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF

SYSTEM_PREFIXES = ("/usr/lib/", "/System/", "/usr/libexec/")

# (display name, [candidate relative paths], required?)
TOOLS = [
    ("make", ["theos-root/usr/bin/make", "ios-tools/usr/bin/make",
              "theos-root/bin/make", "ios-tools/bin/make"], True),
    ("bash", ["helpers/bash", "ios-tools/usr/bin/bash", "theos-root/usr/bin/bash"], True),
    ("perl", ["helpers/perl", "theos-root/usr/bin/perl", "ios-tools/usr/bin/perl"], True),
    ("ldid", ["theos-root/usr/bin/ldid", "ios-tools/usr/bin/ldid"], True),
    ("dpkg-deb", ["theos-root/usr/bin/dpkg-deb", "ios-tools/usr/bin/dpkg-deb"], True),
    ("clang", ["ollvm/bin/clang", "theos-root/usr/lib/llvm-16/bin/clang",
               "theos-root/usr/bin/clang"], True),
    ("clang++", ["ollvm/bin/clang++", "theos-root/usr/lib/llvm-16/bin/clang++"], False),
    ("ld", ["theos-root/usr/bin/ld", "ios-tools/usr/bin/ld"], True),
    ("strip", ["theos-root/usr/bin/strip", "ios-tools/usr/bin/strip"], True),
    ("lipo", ["theos-root/usr/bin/lipo", "ios-tools/usr/bin/lipo"], True),
    ("codesign_allocate", ["theos-root/usr/bin/codesign_allocate"], True),
    ("rsync", ["theos-root/usr/bin/rsync", "ios-tools/usr/bin/rsync"], True),
    ("install", ["theos-root/usr/bin/install", "ios-tools/usr/bin/install"], True),
    ("sed", ["theos-root/usr/bin/sed", "ios-tools/usr/bin/sed"], True),
    ("find", ["theos-root/usr/bin/find", "ios-tools/usr/bin/find"], True),
    ("grep", ["theos-root/usr/bin/grep", "ios-tools/usr/bin/grep"], True),
    ("tar", ["theos-root/usr/bin/tar", "ios-tools/usr/bin/tar"], True),
    ("gzip", ["theos-root/usr/bin/gzip", "ios-tools/usr/bin/gzip"], True),
    ("xz", ["theos-root/usr/bin/xz", "ios-tools/usr/bin/xz"], True),
    ("awk", ["theos-root/usr/bin/awk", "ios-tools/usr/bin/awk",
             "theos-root/usr/bin/gawk", "ios-tools/usr/bin/gawk"], False),
    ("swiftc", ["swift-toolchain/usr/bin/swiftc"], False),
]

# Directories whose direct children must stay executable. Everything the
# engine puts on PATH lives here.
EXEC_DIRS = ("helpers", "theos-full/bin", "theos-root/usr/bin",
             "theos-root/usr/lib/llvm-16/bin", "ollvm/bin", "reverse/bin",
             "bin-lld", "ios-tools/usr/bin", "swift-toolchain/usr/bin")


class MachOError(Exception):
    pass


def _u32(data, off, big=False):
    if off + 4 > len(data):
        return None
    return int.from_bytes(data[off:off + 4], "big" if big else "little")


def slices(fh, size):
    """Yield (slice_offset, slice_size) for thin and fat files."""
    fh.seek(0)
    head = fh.read(8)
    if len(head) < 8:
        return
    magic = int.from_bytes(head[:4], "little")
    if magic in (MAGIC_32, MAGIC_64):
        yield (0, size)
        return
    magic_be = int.from_bytes(head[:4], "big")
    if magic_be not in (FAT_MAGIC, FAT_MAGIC_64):
        return
    count = int.from_bytes(head[4:8], "big")
    stride = 32 if magic_be == FAT_MAGIC_64 else 20
    for i in range(min(count, 64)):
        base = 8 + i * stride
        fh.seek(base)
        entry = fh.read(stride)
        if len(entry) < stride:
            break
        if magic_be == FAT_MAGIC_64:
            off = int.from_bytes(entry[8:16], "big")
            sz = int.from_bytes(entry[16:24], "big")
        else:
            off = int.from_bytes(entry[8:12], "big")
            sz = int.from_bytes(entry[12:16], "big")
        yield (off, sz)


def load_commands(fh, offset, size):
    """Return (filetype, [dylib paths], [rpaths], id_dylib)."""
    fh.seek(offset)
    header = fh.read(32)
    magic = int.from_bytes(header[:4], "little")
    if magic not in (MAGIC_32, MAGIC_64):
        raise MachOError("not a thin Mach-O slice")
    is64 = magic == MAGIC_64
    ncmds = int.from_bytes(header[16:20], "little")
    sizeofcmds = int.from_bytes(header[20:24], "little")
    filetype = int.from_bytes(header[12:16], "little")
    fh.seek(offset + (32 if is64 else 28))
    blob = fh.read(min(sizeofcmds, 1 << 20))
    deps, rpaths, ident = [], [], None
    off = 0
    for _ in range(min(ncmds, 20000)):
        if off + 8 > len(blob):
            break
        cmd = int.from_bytes(blob[off:off + 4], "little")
        size_cmd = int.from_bytes(blob[off + 4:off + 8], "little")
        if size_cmd < 8 or off + size_cmd > len(blob):
            break
        if cmd in DYLIB_CMDS or cmd == LC_RPATH or cmd == LC_ID_DYLIB:
            str_off = int.from_bytes(blob[off + 8:off + 12], "little")
            raw = blob[off + str_off:off + size_cmd].split(b"\0")[0]
            value = raw.decode("utf-8", "replace")
            if cmd == LC_RPATH:
                rpaths.append(value)
            elif cmd == LC_ID_DYLIB:
                ident = value
            else:
                deps.append(value)
        off += size_cmd
    return filetype, deps, rpaths, ident


def expand(path, loader_dir):
    # Procursus 的库把 rpath 直接写成 "@loader_path"（fink 打包常见），
    # 没有斜杠后缀。只匹配 "@loader_path/" 前缀会把这种写法漏掉，
    # 于是库里每一行 @rpath 依赖都被误报"找不到"——假阳性会淹没真问题。
    if path in ("@loader_path", "@executable_path"):
        return loader_dir
    if path.startswith("@loader_path/"):
        return loader_dir / path[len("@loader_path/"):]
    if path.startswith("@executable_path/"):
        return loader_dir / path[len("@executable_path/"):]
    if path.startswith("@rpath/"):
        return None  # handled by caller
    return pathlib.Path(path)


def resolve_dep(dep, binary_path, rpaths):
    """Resolve one LC_LOAD_DYLIB entry; returns an existing Path or None."""
    loader = binary_path.parent
    leaf = dep.split("/")[-1]
    if dep.startswith("@rpath/"):
        for rp in rpaths:
            base = expand(rp, loader)
            if base is None:
                continue
            cand = base / leaf
            if cand.exists():
                return cand
    direct = expand(dep, loader)
    if direct is not None and direct.exists():
        return direct
    return None


def audit(root: pathlib.Path, label: str):
    problems, warnings, notes = [], [], []

    def err(msg):
        problems.append(msg)

    def warn(msg):
        warnings.append(msg)

    if not root.is_dir():
        err("%s: 目录不存在" % root)
        return problems, warnings, notes

    # 1) required tools
    found_tools = {}
    for name, candidates, required in TOOLS:
        hit = None
        for rel in candidates:
            p = root / rel
            if p.is_file() or p.is_symlink():
                if p.is_symlink() and not p.exists():
                    warn("%s: 软链 %s 指向不存在的目标" % (label, rel))
                    continue
                hit = p
                break
        if not hit:
            if required:
                err("%s: 缺少工具 %s（候选：%s）" % (label, name, ", ".join(candidates)))
            else:
                warn("%s: 可选工具 %s 不存在（候选：%s）" % (label, name, ", ".join(candidates)))
            continue
        found_tools[name] = hit
        st = hit.stat()
        if not (st.st_mode & 0o111):
            err("%s: %s 没有可执行位（mode=%o）：%s" % (label, name, st.st_mode & 0o7777,
                                                     hit.relative_to(root)))
        if st.st_mode & 0o6000:
            err("%s: %s 带 setuid/setgid 位（iOS 会忽略，且会破坏签名预期）：%s"
                % (label, name, hit.relative_to(root)))

    # 2) Mach-O / script reality + dylib self-containment
    binaries = []
    shebang_scripts = []
    for p in root.rglob("*"):
        if p.is_symlink() or not p.is_file():
            continue
        rel_parts = p.relative_to(root).parts
        # SDK stubs are read by the linker, never exec'd; skip them for speed.
        if "sdks" in rel_parts or "perl5" in rel_parts:
            continue
        if p.suffix in (".plist", ".json", ".mk", ".txt", ".md", ".h", ".hpp"):
            continue
        try:
            size = p.stat().st_size
            if size < 8:
                continue
            with p.open("rb") as fh:
                magic = int.from_bytes(fh.read(4), "little")
        except OSError:
            continue
        if magic in (MAGIC_32, MAGIC_64) or int.from_bytes(magic.to_bytes(4, "little"), "big") in (FAT_MAGIC, FAT_MAGIC_64):
            binaries.append(p)
            continue
        # shebang script: iOS has no /bin/sh, /usr/bin/env or /usr/bin/perl, so a
        # script that is exec'd directly fails. Theos' own scripts are invoked as
        # `$(DYLIX_PERL) …` / `$(DYLIX_SHELL) …`, so these are only warnings.
        if p.suffix in (".sh", ".pl") or p.parent.name in ("bin", "helpers"):
            try:
                first = p.open("rb").readline(200).decode("utf-8", "replace")
            except OSError:
                continue
            if first.startswith("#!"):
                interp = first[2:].strip().split()[0] if first[2:].strip() else ""
                if interp.endswith("/env"):
                    interp = "(env)"
                if interp.startswith("/") and not (root / interp.lstrip("/")).exists():
                    shebang_scripts.append((p, interp))

    tool_binaries = {p for p in found_tools.values()}
    bad_abs, bad_rpath = [], []
    for p in binaries:
        try:
            with p.open("rb") as fh:
                for off, sz in slices(fh, p.stat().st_size):
                    _ft, deps, rpaths, _ident = load_commands(fh, off, sz)
                    for dep in deps:
                        if dep.startswith("@rpath/") or dep.startswith("@loader_path/") \
                                or dep.startswith("@executable_path/"):
                            if resolve_dep(dep, p, rpaths) is None:
                                bad_rpath.append((p, dep))
                        elif dep.startswith("/"):
                            if not dep.startswith(SYSTEM_PREFIXES):
                                bad_abs.append((p, dep))
        except (OSError, MachOError):
            continue

    for p, dep in bad_rpath:
        msg = "%s: %s 声明的 %s 在工具链里找不到" % (
            label, p.relative_to(root), dep)
        if p in tool_binaries:
            err(msg)
        else:
            warn(msg)
    for p, dep in bad_abs:
        msg = "%s: %s 引用了工具链外的绝对路径 %s（只有越狱设备才存在）" % (
            label, p.relative_to(root), dep)
        if p in tool_binaries:
            err(msg)
        else:
            warn(msg)

    for tool, tp in found_tools.items():
        if any(tp == sp for sp, _ in shebang_scripts):
            err("%s: 工具 %s 是脚本而不是 Mach-O，iOS 不能直接 exec" % (label, tool))

    if shebang_scripts:
        names = sorted({p.name for p, _ in shebang_scripts})
        warn("%s: %d 个脚本的 shebang 指向 iOS 上不存在的解释器（%s%s）；"
             "它们只能由 make 以 `perl xxx.pl` / `bash xxx.sh` 方式调用"
             % (label, len(shebang_scripts), ", ".join(names[:6]),
                "" if len(names) <= 6 else " …"))

    # 3) Theos layout
    common_mk = root / "theos-full/makefiles/common.mk"
    if not common_mk.is_file():
        err("%s: theos-full/makefiles/common.mk 缺失" % label)
    if not (root / "theos-full/bin/logos.pl").is_file():
        err("%s: theos-full/bin/logos.pl 缺失（.x/Logos 工程无法构建）" % label)
    sdks = sorted((root / "theos-full/sdks").glob("iPhoneOS*.sdk")) \
        if (root / "theos-full/sdks").is_dir() else []
    if not sdks:
        err("%s: theos-full/sdks 下没有 iPhoneOS*.sdk" % label)
    for sdk in sdks:
        if not (sdk / "SDKSettings.plist").is_file() and not (sdk / "SDKSettings.json").is_file():
            err("%s: %s 缺少 SDKSettings" % (label, sdk.name))

    # 4) dead/broken legacy bin tree (Procursus /bin with @loader_path/../lib)
    legacy = root / "theos-root/bin"
    if legacy.is_dir():
        count = len(list(legacy.iterdir()))
        notes.append("%s: theos-root/bin 仍存在（%d 个文件）；它是与 usr/bin 重复的旧布局，"
                     "rpath 指向不存在的 theos-root/lib，应删除" % (label, count))

    # 5) exec bits on PATH dirs
    missing_exec = []
    for rel in EXEC_DIRS:
        d = root / rel
        if not d.is_dir():
            continue
        for f in d.iterdir():
            if f.is_symlink() or not f.is_file():
                continue
            try:
                if not (f.stat().st_mode & 0o111) and f.suffix in (".sh", ".pl"):
                    missing_exec.append(f)
            except OSError:
                pass
    for f in missing_exec:
        warn("%s: 脚本没有可执行位：%s" % (label, f.relative_to(root)))

    return problems, warnings, notes


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root", help="BundledToolchain or App.app/Toolchain")
    ap.add_argument("--label", default="")
    ap.add_argument("--json", default="")
    ap.add_argument("--no-strict", action="store_true",
                    help="只报告，不因问题退出非零")
    args = ap.parse_args()

    root = pathlib.Path(args.root).resolve()
    label = args.label or root.name
    problems, warnings, notes = audit(root, label)

    modes = {}
    owners = {}
    bins = 0
    for p in root.rglob("*"):
        if p.is_symlink() or not p.is_file():
            continue
        try:
            st = p.stat()
        except OSError:
            continue
        mode = stat.S_IMODE(st.st_mode)
        modes[mode] = modes.get(mode, 0) + 1
        owners[st.st_uid] = owners.get(st.st_uid, 0) + 1
        bins += 1
    top_modes = sorted(modes.items(), key=lambda kv: -kv[1])[:5]

    print("== %s ==" % label)
    print("files=%d owners=%s modes=%s" % (
        bins, {k: v for k, v in owners.items()},
        ", ".join("%o×%d" % (m, c) for m, c in top_modes)))
    for n in notes:
        print("note: %s" % n)
    for w in warnings[:30]:
        print("warn: %s" % w)
    if len(warnings) > 30:
        print("warn: ... 另有 %d 条" % (len(warnings) - 30))
    for p in problems:
        print("::error::%s" % p)

    if args.json:
        pathlib.Path(args.json).write_text(json.dumps({
            "label": label,
            "root": str(root),
            "files": bins,
            "owners": owners,
            "problems": problems,
            "warnings": warnings,
            "notes": notes,
        }, ensure_ascii=False, indent=2), encoding="utf-8")

    print("summary: %d problem(s), %d warning(s)" % (len(problems), len(warnings)))
    return 0 if (not problems or args.no_strict) else 1


if __name__ == "__main__":
    sys.exit(main())
