#!/bin/bash
# work3：把 Workbench2 的完整 Theos / OLLVM / Swift 运行时装配进 App 包。
# 由 CI 调用，产物是 Toolchain/ 目录；不在仓库里存二进制。
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TC="${1:-BundledToolchain}"
RT="https://github.com/JiuJiuyu77/Workbench-Runtime/releases/download/runtime-v3"

mkdir -p "$TC"
echo "===== Theos 运行时 ====="
curl -L --retry 3 --retry-delay 5 -o /tmp/SparkTheosRuntimeV3.tar.gz \
  "$RT/SparkTheosRuntimeV3.tar.gz"
tar xzf /tmp/SparkTheosRuntimeV3.tar.gz -C "$TC"
# 兼容单层顶层目录
COUNT=$(ls -A "$TC" | wc -l | tr -d ' ')
if [ "$COUNT" = "1" ]; then
  TOP=$(ls -A "$TC")
  if [ -d "$TC/$TOP" ]; then
    echo "==> 压平 $TOP"
    cp -R "$TC/$TOP/." "$TC/"
    rm -rf "$TC/$TOP"
  fi
fi

echo "===== OLLVM / 逆向工具 ====="
curl -L --retry 3 --retry-delay 5 -o /tmp/WorkbenchExtras.tar.gz \
  "$RT/WorkbenchExtras.tar.gz"
tar xzf /tmp/WorkbenchExtras.tar.gz -C "$TC"
# 运行时 tar 里有 0555 目录：先恢复可写，后面才能替换 makefiles
chmod -R u+rwX "$TC" 2>/dev/null || true

echo "===== iPhoneOS SDK ====="
# SDK 必须放在 $THEOS/sdks：包内 theos-full 在设备上是只读的，
# 运行时无法再往里复制，必须在 CI 里就位。
# 压缩包顶层有的带 sdks/（17.0 / 26.5），有的是 SDK 根目录（16.5），
# 统一解到临时目录再把 iPhoneOS*.sdk 平铺到 theos-full/sdks。
mkdir -p "$TC/theos-full/sdks"
extract_sdk() {
  local archive="$1" tmp
  tmp="$(mktemp -d /tmp/sdk-extract.XXXXXX)"
  tar xzf "$archive" -C "$tmp"
  local sdk
  find "$tmp" -maxdepth 3 -type d -name 'iPhoneOS*.sdk' | while read -r sdk; do
    local base
    base="$(basename "$sdk")"
    rm -rf "$TC/theos-full/sdks/$base"
    mv "$sdk" "$TC/theos-full/sdks/$base"
  done
  rm -rf "$tmp"
}
for name in iPhoneOS17.0.sdk.tar.gz iPhoneOS26.5.sdk.tar.gz; do
  curl -L --retry 3 --retry-delay 5 -o "/tmp/$name" "$RT/$name"
  extract_sdk "/tmp/$name"
done
# 16.5 SDK 随仓库分发（30MB），保证离线至少有一份可用
extract_sdk "$ROOT/SDK16.5.tar.gz"

echo "===== Swift 6.4.3（iOS 原生） ====="
curl -L --retry 3 --retry-delay 5 -o /tmp/SwiftToolchain.tar.gz \
  "https://github.com/JiuJiuyu77/Workbench2/releases/download/swift-6.4.3/SwiftToolchain.tar.gz"
rm -rf "$TC/swift-toolchain"
mkdir -p "$TC/swift-toolchain"
tar xzf /tmp/SwiftToolchain.tar.gz -C "$TC/swift-toolchain"
# 有些产物多套一层 usr/ 之外的单目录
if [ ! -x "$TC/swift-toolchain/usr/bin/swiftc" ]; then
  CAND=$(find "$TC/swift-toolchain" -path '*/usr/bin/swiftc' \( -type f -o -type l \) | head -1 || true)
  if [ -n "$CAND" ]; then
    SRC=$(cd "$(dirname "$CAND")/../.." && pwd)
    echo "==> swift 根目录：$SRC"
    cp -R "$SRC/." "$TC/swift-toolchain/"
  fi
fi
test -x "$TC/swift-toolchain/usr/bin/swiftc" || {
  echo "::error::Swift 工具链缺少 usr/bin/swiftc"
  find "$TC/swift-toolchain" -maxdepth 4 -type d | head -20
  exit 1
}

echo "===== 刷新 Theos makefiles ====="
PIN=8167f59de02fd32cf45b16bfcb1330dfa5c9974c
rm -rf /tmp/theos-upstream
git init -q /tmp/theos-upstream
git -C /tmp/theos-upstream fetch -q --depth 1 https://github.com/theos/theos.git "$PIN"
git -C /tmp/theos-upstream checkout -q FETCH_HEAD
rm -rf "$TC/theos-full/makefiles"
cp -R /tmp/theos-upstream/makefiles "$TC/theos-full/makefiles"
test -f "$TC/theos-full/makefiles/common.mk"
test -f "$TC/theos-full/bin/logos.pl" || {
  echo "::error::theos-full/bin/logos.pl 缺失"; exit 1
}

echo "===== ldid / Orion / ccache / OLLVM / reverse ====="
bash "$ROOT/scripts/prepare_bundle_extras.sh" "$TC"

echo "===== Procursus iOS 工具（perl/make/dpkg/cctools） ====="
bash "$ROOT/scripts/fetch_ios_tools.sh" "$TC"

echo "===== 裁剪 ====="
python3 "$ROOT/scripts/prune_toolchain.py" "$TC"

# Theos 的 rules.mk 要求 vendor/include/.git 与 vendor/lib/.git 存在
for rel in theos-full theos-root/theos theos; do
  [ -f "$TC/$rel/makefiles/common.mk" ] || continue
  for sub in include lib; do
    mkdir -p "$TC/$rel/vendor/$sub"
    [ -e "$TC/$rel/vendor/$sub/.git" ] || : > "$TC/$rel/vendor/$sub/.git"
  done
done

# 可执行位
chmod -R u+rwX,go+rX "$TC" 2>/dev/null || true
# 注意：BSD/macOS 的 xargs 没有 -r（GNU 专有），以前这条静默失败，
# 缓存恢复后嵌套脚本就一直没有执行位。改成 -exec，两端都成立。
for d in helpers theos-full/bin theos-root/usr/bin theos-root/usr/lib/llvm-16/bin \
         ollvm/bin reverse/bin bin-lld ios-tools/usr/bin swift-toolchain/usr/bin; do
  [ -d "$TC/$d" ] || continue
  find "$TC/$d" -maxdepth 1 -type f -exec chmod 0755 {} + 2>/dev/null || true
done
if [ ! -e "$TC/helpers/perl" ] && [ -f "$TC/theos-root/usr/bin/perl" ]; then
  ln -s ../theos-root/usr/bin/perl "$TC/helpers/perl"
fi
if [ ! -e "$TC/helpers/bash" ]; then
  for rel in ios-tools/usr/bin/bash theos-root/usr/bin/bash helpers/bash; do
    [ -f "$TC/$rel" ] || continue
    ln -s "../$rel" "$TC/helpers/bash"
    break
  done
fi

echo "---- 关键组件 ----"
for f in theos-full/makefiles/common.mk theos-full/bin/logos.pl \
         theos-root/usr/bin/make theos-root/usr/bin/ldid theos-root/usr/bin/dpkg-deb \
         theos-root/usr/bin/rsync theos-root/usr/bin/install \
         ollvm/bin/clang swift-toolchain/usr/bin/swiftc helpers/bash helpers/perl; do
  if [ -e "$TC/$f" ]; then echo "  OK  $f"; else echo "  MISS $f"; fi
done
ls "$TC/theos-full/sdks" 2>/dev/null || true
du -sh "$TC"
