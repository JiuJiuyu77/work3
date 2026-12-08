# work3 构建链路审计报告

审计对象：`https://github.com/JiuJiuyu77/work3`（main @ `7a4fdb2`，28 commits，1090 个 `.swift`，检出 964 MB）
审计日期：2026-12-09
审计范围：CI 装配链（`.github/workflows/build.yml` + `scripts/**`）、设备侧编译链（`DylixCore/DylixCompilerEngine.m`、`DylixAI/ObjC/Binary/TFAIBinary.m`、`DylixCore/DebPackage.m`）、随包运行时 `SparkTheosRuntimeV3.tar.gz` / `WorkbenchExtras.tar.gz` 的实际内容。

> 先说明一个前提：仓库最近一次 CI 运行是**成功**的（run 30 / `48069269016`，commit `7a4fdb2`）。所以"构建问题"不是 CI 红，而是**打包声明的缺陷与设备侧静默失效**——CI 能把 IPA 造出来，但包里的工具链/权限/版本一致性没有校验，坏包会一路发到手机上。本报告按这条链路取证。

---

## 一、三个问题的直接回答

### 1. 是否"正确用 root 助手 spawn 子进程调用编译命令"？

**没有 root 助手，也不需要。这是对的。**

全仓库只有三处 `posix_spawn`，都在 App 进程内直接拉起子进程，没有任何 launchd 服务、setuid 二进制或特权 helper：

| 位置 | 用途 |
| --- | --- |
| `DylixCore/DylixCompilerEngine.m:274` | 编译主链：`make` / `logos.pl` / `dpkg-deb` / `ldid` 等一切都从这里 spawn |
| `DylixAI/ObjC/Binary/TFAIBinary.m:130` | `llvm-mc` 反汇编（首选路径） |
| `DylixAI/ObjC/Binary/TFAIBinary.m:187` | `otool -l` 回退路径 |

为什么不需要 root：编译的输入输出全部在 App 沙盒内（工程副本、`Documents/tmp`、bundle 内的 `Toolchain/`），没有一步要写 `/usr`、`/var/jb` 或 `/Library`。iOS 上能否 `exec` 只取决于**签名有效 + 文件有执行位**，与文件属主是不是 root 无关；`setuid` 位在 App 容器里会被内核忽略，加了只会让签名复杂化。

前提是 App 必须按 TrollStore（`platform-application` + no-sandbox）安装，否则 `posix_spawn` 会直接 `EPERM`。引擎已把这条证据打进构建日志：`[preflight] process uid=… euid=…`（`DylixCompilerEngine.m:459`），`posix_spawn` 失败时也会带 `uid` 一起打印（:292）。出问题时先看这两行，bisect 方向立刻明确。

### 2. 编译环境是否正确？

**大体正确，但有 6 处会静默失效的点，已全部修掉。**

Theos 在 iOS 上不走 `xcrun`：`makefiles/platform/Darwin.mk` 在没有 `xcode-select` 时把平台判为 `iphone`，`targets/_common/darwin_head.mk` 里 `__invocation = $(1)`，也就是说 **clang / ld / ldid / strip / lipo 全部按 PATH 顺序解析**。设备侧的运行时 `theos-full/toolchain` 是空目录（印证了这点），所有工具实体在 `theos-root/usr/bin`（288 个文件）。

因此 PATH 就是编译环境的全部。审计结果：

- 工具链二进制依赖自洽：`make` / `perl` / `ldid` / `dpkg-deb` / `clang-16` / `ld` 的 `LC_RPATH` 均为 `@loader_path/../lib`，所需 `libiosexec` / `libintl` / `libperl` / `libplist-2.0.3` / `libz-ng` / `libzstd` / `liblzma` / `libmd` / `libxar` / `libtapi` 全在 `theos-root/usr/lib`。没有 `/var/jb` 之类越狱专属绝对路径。
- SDK 三份齐全：`theos-full/sdks` 下有 `iPhoneOS16.5.sdk` / `17.0.sdk` / `26.5.sdk`，均带 `SDKSettings.plist` 与 `usr/include`。
- 但 **`theos-root/bin` 是一棵 45 个文件的旧布局复制品**（`usr/bin` 的早期副本，全部 0444，rpath 指向并不存在的 `theos-root/lib`），而引擎的 PATH 第 5 位正是它。只要有人"顺手"把它 chmod 0755，第一条 recipe 就会 dyld 报 `Library not loaded: @rpath/libiosexec.1.dylib`。→ 已从运行时删除，并从 PATH 移除（`prune_toolchain.py:94`、`DylixCompilerEngine.m:648`）。
- `awk` 在运行时里**不存在**（`fetch_ios_tools.sh` 要从 Procursus 抓 `gawk` 再建别名），而 Theos 的 `swift-bootstrapper.pl` 会调它；抓取失败时原脚本**静默跳过**，故障推到设备上第一条 Swift recipe 才爆。→ 改为 CI 阶段硬校验失败。
- `TMPDIR` 为空时代码回落 `/tmp`，iOS 沙盒里没有 `/tmp`，perl `File::Temp` / `dpkg-deb` 会直接失败。→ 改为建 `Documents/tmp`。
- 继承来的 `DYLD_INSERT_LIBRARIES` / `DYLD_LIBRARY_PATH` 会带进 clang（越狱/插件环境下这是注入目录），子进程 dyld 阶段可能加载到 ABI 不同的库。→ 已整体清洗，只用工具链目录重建。
- `prepare_toolchain.sh` 里用 `xargs -r` 补执行位。`-r` 是 GNU 扩展，**macOS 的 BSD xargs 不认识**，`set -e` 下会直接报错，而末尾 `|| true` 又把错误吞掉——执行位一个都没补上，tar 缓存恢复后依然 0444。→ 换成 `find -maxdepth 1 -type f -exec chmod 0755 {} +`。

### 3. 工具链是否正确"声明为 root 二进制"？

**分两层看，结论是：IPA 里的工具链不该也不能声明 root；deb 里的 root:wheel 由代码正确写入。**

- **IPA / App 包内**：`zip` 只记录 `mode`（Python 的 `zipfile.write()` 会把 0755 写进 `external_attr`，实测 `0o100755` 可读回），**不记录 uid/gid**。iOS 安装时按当前用户重新落盘，属主不可能是 root 也不是问题——所以"把工具链声明成 root 二进制"在 IPA 上无处可声明，硬塞 setuid 反而会被签名/安装方清掉，甚至导致启动失败。
- **deb 包内**：这才是真正需要 root 声明的地方。引擎走 `DylixCore/DebPackage.m`，自己写 ustar 头：`mode` 写 `0755`（:11），`uid`/`gid` 写 `0`（:12），`uname` 写 `root`（:16, offset 265），`gname` 写 `wheel`（:16, offset 297）。属主由**头字段**声明，与进程 EUID 无关——这条实现是正确的。
- **但 `make package` 这条支路不保证**：Theos 的 `makefiles/package/deb.mk:79` 固定 `$(FAKEROOT) -r $(DPKG_DEB) …`，而 `bin/fakeroot.sh` 在找不到 `fakeroot` 二进制且带了 `-r`（required）时会把 `$fakeroot` 置空、直接跑 `dpkg-deb`。于是 deb 条目属主 = staging 目录里文件的真实属主：
  - TrollStore 下 App 进程本身是 root，`fakeroot.sh` 走 `EUID -eq 0` 分支，结果 `0:0`（`uname` 为空但数值正确），可用；
  - 若以普通签名（AltStore/Sideloadly）侧载，进程是 mobile(501)，产出 `501:501` 的 deb，装到 rootful 设备上会装到 `/var/mobile` 而不是 `/`，属于**功能性错误**。
  - 另外 `fakeroot.sh` 里写死 `persistence=/tmp/dhbxxx` 并 `mkdir -p /tmp`——iOS 沙盒没有 `/tmp`，该脚本在这行就先报错（无 `set -e`，会继续跑，但 `-r` 之外的分支逻辑已经不可靠）。
  - `DylixCompilerEngine.m` 里设的 `THEOS_USE_FAKEROOT=0` **不是 Theos 认识的变量**，`deb.mk` 不读它，纯属无效配置（保留只是为了记录意图，见下文残余风险 R2）。

---

## 二、缺陷清单与修复

| 编号 | 缺陷 | 后果 | 修复 |
| --- | --- | --- | --- |
| D01 | `prepare_toolchain.sh` 用 GNU 专用 `xargs -r`，且 `\|\| true` 吞错 | 执行位没补上，设备上 `make: Permission denied` | 改 `find -exec chmod 0755 {} +`；PATH 相关目录统一递归补 |
| D02 | 运行时内含 `theos-root/bin` 旧布局树（45 个 0444、rpath 指向不存在的 lib），且在 PATH 第 5 位 | 一旦被 chmod 就 dyld `Library not loaded` | 删除该目录 + 从 PATH 移除（所需 `tar/gzip/ln/cp/mv/rm/mkdir/cat` 在 `usr/bin` 均有同名副本） |
| D03 | `prune_toolchain.py` 用 `shutil.rmtree(ignore_errors=True)` 删 0555 目录 | **静默失败**：日志说"已裁剪"，实际一个文件没删（本次实测复现） | 先 chmod 父链与子树，再删，删完断言不存在，失败即 `exit 1` |
| D04 | 子进程继承 `DYLD_INSERT_LIBRARIES` / `DYLD_LIBRARY_PATH` 等注入变量 | 越狱环境下 clang 加载到不匹配的库，编译器一启动就崩 | 新增 `DXSanitizedEnvironment`，剔 9 个 DYLD_* 变量，库搜索路径只用工具链重建 |
| D05 | `TMPDIR` 缺失时回落 `/tmp` | iOS 无 `/tmp`，perl/dpkg-deb 失败 | 改回落到 `Documents/tmp` 并创建 |
| D06 | PATH 含不存在的目录、且不校验工具是否存在/可执行 | 报错点被推到 `make` 内部，日志只说 "not found" | 新增 `DXToolchainPreflight`：逐项检查 12 个必需工具的路径/执行位/属主/mode/setuid，包可写时自动补 0755，并打印 uid/euid |
| D07 | `fetch_ios_tools.sh` 抓 `awk`/`bash` 失败静默跳过 | 设备侧到第一条 Swift recipe 才失败 | 改为必需项校验，缺则 `::error::` + `exit 1` |
| D08 | 设备侧补丁只覆盖 5 个 Theos 脚本，`package_app.py` 打了 6 处 | `.x`(Logos) 构建链上的 `gen-commands.pl` 直接 exec 会 `Permission denied` | 补 `gen-commands.pl` 前缀，与打包脚本对齐 |
| D09 | CI 只校验源树，不校验**成品 IPA** | 缓存 tar / `cp -R` 丢执行位、缺条目、版本漂移全都能过 | 新增 `verify_ipa.py`：读成品 zip，校验唯一 `Payload/*.app`、`TSPreAppliedExploitType==2`、`CFBundleExecutable` 存在、版本匹配、10 类必需条目（4 个精确路径 + 6 个多候选）、`Toolchain/*` 每个直接子文件 mode 含 `0o111`、2 GiB 上限 |
| D10 | `verify_app.py` 硬编码主二进制名 `Workbench`，缺主二进制只警告 | 改 `PRODUCT_NAME` 后门禁失效 | 改从 `Info.plist` 读 `CFBundleExecutable`；缺失或非 `MH_EXECUTE`+CMS 一律 `::error::` |
| D11 | 工具链缓存键写死 `v3-`，与脚本内容无关 | 改装配脚本后仍复用旧 tar（旧布局/旧权限） | 改为 `work3-toolchain-v4-${{ hashFiles(...) }}` |
| D12 | 版本号只在 `package_app.py` 一处出现，`tag` 与包内版本无关联 | `v1.0.1` 可能发出 `1.0.0` 的包，TrollStore 永远显示错版本 | 新增「计算版本号」步骤（tag → 去 `v`，否则 `1.0.0`），写 `GITHUB_ENV`+`GITHUB_OUTPUT`；release 任务用 `check_release_tag.py` 比对 tag 与包内 `CFBundleShortVersionString` |
| D13 | release 任务只下载 IPA，却要执行仓库里的校验脚本 | 首次发版必红（`can't open file scripts/work3/...`） | release 任务补 `actions/checkout` |
| D14 | `audit_toolchain.py` 的 `expand()` 只认 `@loader_path/` 前缀 | Procursus 库里写成 `@loader_path`（无斜杠）的 rpath 全部失效，45 条假警告淹没真问题 | 支持精确 `@loader_path` / `@executable_path` |
| D15 | `posix_spawn` 不重置信号处置与掩码 | App 常把 `SIGPIPE` 设 `SIG_IGN`，子进程 exec 后继承该处置：消费者提前关管道时 `clang` 往破管道写而不死，产物可能残缺；线程掩码里的 `SIGCHLD` 也会带进子进程 | 增加 `POSIX_SPAWN_SETSIGDEF`（HUP/INT/QUIT/PIPE/TERM/CHLD/ALRM/USR1/USR2 恢复默认）与 `POSIX_SPAWN_SETSIGMASK`（清空掩码） |

新增/改写的门禁（`build.yml`）：`静态检查`（全部 `*sh` 过 `bash -n`、全部 `*py` 过 `ast.parse`、`plutil -lint`）、`工具链自检（静态）`、`放入工具链后二次审计（--label in-app）`、`核验`（成品 IPA 校验 + 必需条目 + 签名 CMS）、`上传审计结果`（audit/verify/xcodebuild 日志，14 天）。

---

## 三、本地实测证据

对真实运行时 `SparkTheosRuntimeV3.tar.gz`（272,221,041 B，解包 1.1 GB）跑审计：

第一轮：`summary: 0 problem(s), 106 warning(s)`，其中绝大多数指向 `theos-root/bin` 那棵旧树（`@rpath/libiosexec.1.dylib`、`libintl.8.dylib` 找不到）。

删除旧树 + 修掉审计自身的假阳性（见 D14）后：

```
$ python3 scripts/work3/audit_toolchain.py .tmp-tc/rt
summary: 0 problem(s), 7 warning(s)
```

这 7 条逐条都有解释，不是待修缺陷：

1. `awk` 不存在——`fetch_ios_tools.sh` 负责从 Procursus 抓 `gawk` 并建别名，CI 装配阶段补齐（已改为缺则硬失败）。
2. `swiftc` 不存在——Swift 工具链来自单独的 `SwiftToolchain.tar.gz`，运行时包里本来就没有。
3~6. `theos-root/usr/sbin/nologin` / `reboot` 缺 `libcrypt` / `libpam`——`sbin` 不在构建 PATH 里，只被系统工具用，构链不涉及。
7. 50 个脚本的 shebang 指向 iOS 不存在的解释器——Theos 一律以 `perl xxx.pl` / `bash xxx.sh` 形式调用，这正是引擎里 `DXEnsureTheosScriptPrefixes` 补前缀的原因。

修复 D03 前，`prune_toolchain.py` 的输出是"removed 1 entries, freed 5.9 MB"，而 `theos-root/bin` 仍然存在——这就是静默失败现场；修复后 `ls theos-root/` 只剩 `etc manifest.json sbin theos usr`。

**审计工具本身的假阳性（D14）**：Procursus 的库把 rpath 直接写成 `@loader_path`（无斜杠后缀），原实现只匹配 `@loader_path/` 前缀，导致库里每一行 `@rpath` 依赖都被判"找不到"（一次性制造 45 条假警告）。假阳性比漏报更危险——它会训练人忽略整个警告通道。

其他实测：
- `zipfile.write()` 是否保留执行位：`external_attr = 0o100755` 可读回 → IPA 本身不丢权限，问题只出在中间环节（缓存 tar、`cp -R`），所以 D09 的成品校验是必要的兜底。
- `llvm-mc` 在运行时里**不存在**（`theos-root/usr/lib/llvm-16/bin` 只有 clang 系列），`TFAIBinary` 的首选路径必然落空、实际走 `otool -l` 回退；`otool` 存在，功能可用，故不改。
- 签名顺序 `ldid -S` → `ct_bypass` 不能反（反了 TrollStore 装完启动即退）；`package_app.py` 已是先写 plist 再签一次，未改动。

---

## 四、沙盒 / JIT / 子进程签名

**非沙盒：是，靠私有 entitlement 声明，且只有在 CoreTrust 签名被信任时才生效。**

`Dylix.entitlements` 里有 `com.apple.private.security.no-sandbox`、`platform-application`、`run-unsigned-code`、`get-task-allow`、`com.apple.private.amfi.can-allow-non-platform`、`can-execute-cdhash`，以及 `com.apple.security.exception.files.absolute-path.read-write = "/"`（整盘读写，iSH 与工具链都需要）。这套私有 entitlement 在 iOS 上要先通过签名信任检查：只有 TrollStore（CoreTrust / `TSPreAppliedExploitType=2`）安装的包才被认，普通侧载（免费证书 / 企业证书）会因 entitlement 不被授权而在启动时被杀，日志里是 `Code Signing Error` 或直接无声退出。

**JIT：声明是全的，缺哪一条 iSH 就只能跑解释器。**

- `dynamic-codesigning`（iOS 上的正式名）→ 允许 `mprotect(PROT_EXEC)` 映射匿名内存；
- `com.apple.security.cs.allow-jit` + `com.apple.private.cs.allow-jit`（macOS 拼法与私有拼法各一份）；
- `com.apple.security.cs.allow-unsigned-executable-memory`；
- `get-task-allow` 让 ldid 置上 `CS_GET_TASK_ALLOW`，amfid 才会放行 `dynamic-codesigning`。

所以这条链是完整的：`no-sandbox`（能 exec）→ `platform`（不受容器限制）→ `dynamic-codesigning` + `CS_DEBUGGED`（JIT 可映射）。

**子进程签名：顺序与覆盖都正确，而且 CI 有门禁。**

`package_app.py` 的顺序是：`strip_macho_signatures.py` 清掉旧签名 → 对**整包每一个** `MH_EXECUTE`/`MH_DYLIB`/`MH_BUNDLE` 执行 `ldid -S Dylix.entitlements` → 再 `ct_bypass` 换成 CoreTrust CMS。顺序不能反：ldid 重签会把 `ct_bypass` 的 CMS 覆盖成普通 ad-hoc，TrollStore 装完启动即退（build-21 就是这么坏的）。

`verify_app.py --require-cms` 会遍历整包（含 `Toolchain/`）所有可签名 Mach-O，逐个检查 SuperBlob 里有没有 `0x10000`（CMS）槽位，打印 `mach-o: N signable, N signed, N with CMS bypass`，缺一个就 `::error::`。所以"子进程有没有签对"不是靠人工判断，而是每次构建都验。

脚本（`*.sh`/`*.pl`）不签名也不需要：exec 脚本时内核只校验解释器（`helpers/bash`、`perl`）的签名。

---

## 五、残余风险与建议

- **R1 设备端最终验证仍要真机**：本次审计在 Linux 上完成，无 Xcode/Foundation 头，`DylixCompilerEngine.m` 的改动只能静态检查（`{}` 去注释后 190/190 配平、括号 531/531、方括号 569/569、泛型与格式符人工复核），真实编译结果以首次 CI 为准。若首编失败，先看 `DXToolchainPreflight` 段。
- **R2 `make package` 的 deb 属主仍取决于 EUID**：建议后续统一走引擎的 `DebPackage.m`；若必须用 Theos 打包，可在 `deb.mk` 之外设 `FAKEROOT=`，或给 `fakeroot.sh` 打 `persistence=${TMPDIR:-/tmp}` 的小补丁（当前未做，避免改动上游 Theos 文件）。
- **R3 `defat()` 对 `lipo` 失败的文件直接 `unlink`**：这是潜在的数据丢失风险（剪掉 fat 架构失败就删文件），本次未改，建议下轮改为"保留并报警"。
- **R4 `Dylix.xcscheme` 的 `BuildableName` 写 `Dylix.app`，而 pbxproj 里 `PRODUCT_NAME = Workbench`**：CI 用 `-scheme Dylix` 产物仍是 `Workbench.app`（run 30 已验证），当前无影响，但改产物名时会踩到。

---

## 六、复现命令

```bash
# 工具链静态审计（CI 同款门禁）
python3 scripts/work3/audit_toolchain.py BundledToolchain --json build-audit-toolchain.json

# 裁剪（幂等，含只读目录处理）
python3 scripts/prune_toolchain.py BundledToolchain

# 成品 IPA 校验
python3 scripts/work3/verify_ipa.py build/*.ipa --expect-version 1.0.0

# tag 与包内版本一致性
python3 scripts/work3/check_release_tag.py build/*.ipa v1.0.0
```
