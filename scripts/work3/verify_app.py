#!/usr/bin/env python3
"""work3: verify the signature the device will actually look at.

Why this exists
---------------
TrollStore installs an app that declares `TSPreAppliedExploitType=2` (CVE-2023-41991,
CMS/SignerInfo) *without* re-signing it: the binary must already carry a
CoreTrust-bypass signature when it lands on the device. That signature is
produced by `ct_bypass` as a SuperBlob with a CMS blob (slot 0x10000). A plain
`ldid -S` signature has no CMS slot at all.

Re-signing the main executable with ldid after ct_bypass therefore silently
downgrades it to a normal ad-hoc signature; the app then installs but is
refused at exec time — the user sees an instant quit with no crash report.
That is exactly what happened in the build-21 pipeline, which ran
"ldid -S → ct_bypass" for every Mach-O and then re-signed `Workbench` with
ldid again after touching Info.plist.

So: every Mach-O in the bundle is signed, and the executable (plus the
embedded frameworks / appex) must carry the CMS blob.

Usage: python3 scripts/work3/verify_app.py <App.app> [--require-cms]
Exit:  0 ok, 1 a signature problem was found
"""
import argparse
import pathlib
import plistlib
import sys

SIGNABLE_FILETYPES = {2, 6, 8}          # MH_EXECUTE / MH_DYLIB / MH_BUNDLE
LC_CODE_SIGNATURE = 0x1D
CSSLOT_SIGNATURESLOT = 0x10000
# Mach-O filetypes that TrollStore's install path requires to be bypass-signed.
CMS_REQUIRED_TYPES = {2, 6, 8}


def _u32(data, off, big=False):
    if off + 4 > len(data):
        return None
    return int.from_bytes(data[off:off + 4], "big" if big else "little")


def macho_slices(data):
    """Yield (filetype, offset) for every thin slice of a Mach-O / fat file."""
    if len(data) < 8:
        return
    magic_le = _u32(data, 0)
    if magic_le in (0xFEEDFACE, 0xFEEDFACF):
        yield (_u32(data, 12), 0)
        return
    magic_be = _u32(data, 0, big=True)
    if magic_be not in (0xCAFEBABE, 0xCAFEBABF):
        return
    count = _u32(data, 4, big=True) or 0
    stride = 32 if magic_be == 0xCAFEBABF else 20
    for i in range(min(count, 64)):
        base = 8 + i * stride
        if magic_be == 0xCAFEBABF:
            off = int.from_bytes(data[base + 8:base + 16], "big")
        else:
            off = _u32(data, base + 8, big=True)
        if off is None or off + 16 > len(data):
            continue
        yield (_u32(data, off + 12), off)


def signature_slots(data, slice_off):
    """(has_signature, has_cms) for one slice."""
    magic = _u32(data, slice_off)
    if magic not in (0xFEEDFACE, 0xFEEDFACF):
        return (False, False)
    is64 = magic == 0xFEEDFACF
    ncmds = _u32(data, slice_off + 16) or 0
    off = slice_off + (32 if is64 else 28)
    sig_off = sig_size = None
    for _ in range(min(ncmds, 10000)):
        cmd = _u32(data, off)
        size = _u32(data, off + 4)
        if cmd is None or size is None or size < 8:
            break
        if cmd == LC_CODE_SIGNATURE:
            sig_off = _u32(data, off + 8)
            sig_size = _u32(data, off + 12)
            break
        off += size
    if sig_off is None or not sig_size or sig_off + sig_size > len(data):
        return (False, False)
    blob = data[sig_off:sig_off + sig_size]
    if len(blob) < 12:
        return (True, False)
    # SuperBlob: magic, length, count, then (type, offset) pairs.
    count = int.from_bytes(blob[8:12], "big")
    for i in range(min(count, 32)):
        entry = 12 + i * 8
        if entry + 8 > len(blob):
            break
        slot = int.from_bytes(blob[entry:entry + 4], "big")
        if slot == CSSLOT_SIGNATURESLOT:
            return (True, True)
    return (True, False)


def inspect(path):
    try:
        data = path.read_bytes()
    except OSError:
        return None
    found = []
    for filetype, off in macho_slices(data):
        found.append((filetype, *signature_slots(data, off)))
    return found


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("app")
    ap.add_argument("--require-cms", action="store_true",
                    help="fail when an executable/dylib/bundle has no CMS blob (ct_bypass not last)")
    args = ap.parse_args()

    app = pathlib.Path(args.app).resolve()
    if not app.is_dir():
        print("no such app: %s" % app)
        return 1

    total = signed = cms = 0
    missing_cms = []
    for path in sorted(app.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        info = inspect(path)
        if not info:
            continue
        for filetype, has_sig, has_cms in info:
            if filetype not in SIGNABLE_FILETYPES:
                continue
            total += 1
            if has_sig:
                signed += 1
            if has_cms:
                cms += 1
            elif args.require_cms and filetype in CMS_REQUIRED_TYPES:
                missing_cms.append(path.relative_to(app))

    print("mach-o: %d signable, %d signed, %d with CMS bypass" % (total, signed, cms))
    # 主可执行文件从 Info.plist 的 CFBundleExecutable 取：写死 "Workbench"
    # 时，产品名一改（或 target 改名）这里就会静默变成「没有主二进制、直接通过」。
    info = {}
    plist = app / "Info.plist"
    if plist.is_file():
        try:
            info = plistlib.loads(plist.read_bytes())
        except Exception:  # noqa: BLE001 - a broken plist is reported below
            info = {}
    exe_name = info.get("CFBundleExecutable") or app.stem
    main_exe = app / exe_name
    if not main_exe.is_file():
        print("::error::主可执行文件不存在：%s（CFBundleExecutable=%s）" % (main_exe, exe_name))
        return 1
    info = inspect(main_exe) or []
    main_ok = any(filetype == 2 and has_cms for filetype, _sig, has_cms in info)
    print("main executable (%s) CMS bypass: %s" % (exe_name, "yes" if main_ok else "NO"))
    if args.require_cms and not main_ok:
        print("::error::%s 主二进制没有 CMS 绕过签名——"
              "ldid 在 ct_bypass 之后重签过，TrollStore 安装后会启动即退" % exe_name)
        return 1

    if missing_cms:
        print("missing CMS (first 20):")
        for rel in missing_cms[:20]:
            print("  %s" % rel)
        if len(missing_cms) > 20:
            print("  ... %d more" % (len(missing_cms) - 20))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
