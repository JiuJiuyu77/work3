#!/bin/bash
# work3：CI 里生成 Xcode 工程所需的静态库 / rootfs（原 MAC-GENERATED 清单）。
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

echo "===== iSH 头文件 ====="
python3 scripts/build_ish.py --headers-only

echo "===== iSH 静态库（device） ====="
python3 scripts/build_ish.py --platform device

echo "===== REipa classdump 静态库 ====="
python3 scripts/build_classdump.py --platform device

echo "===== libgit2 静态库 ====="
python3 scripts/build_git.py --platform device

echo "===== Alpine rootfs（fakefs zip） ====="
./scripts/prepare_dylix_rootfs.sh

echo "---- 产物检查 ----"
for f in build/ish/device/manifest.json \
         build/classdump-device/libtweakforge_classdump.a \
         build/git-device/libgit2.a \
         Resources/alpine-rootfs-3.21.0.zip; do
  test -e "$f" && echo "  OK  $f" || { echo "  MISS $f"; exit 1; }
done
